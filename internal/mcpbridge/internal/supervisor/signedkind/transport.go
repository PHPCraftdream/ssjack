package signedkind

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpflow"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Four exported errors: ErrUnavailable covers setup/lifecycle refusal, ErrRefused
// covers definite operation failure, ErrUncertain covers possibly-acted requests
// and forbids replay, and ErrClosed covers admission after closure. Adapter classes
// map invalid_config to ErrUnavailable; signing_failed, route_failed,
// unreadable_response, unverified_response, unpinned_signer,
// unverified_unauthorized, signed_rejection, forbidden_tool and call_failed to
// ErrRefused; outcome_uncertain to ErrUncertain;
// encryption_mismatch is ErrRefused with a hint.
var (
	ErrUnavailable = errors.New("signed MCP transport unavailable")
	ErrRefused     = errors.New("signed MCP operation refused")
	ErrUncertain   = errors.New("signed MCP operation outcome uncertain; do not replay: it may have taken effect, check the state first")
	ErrClosed      = errors.New("signed MCP transport closed")
)

type SignedAdapter interface {
	Invoke(context.Context, string, any, any) error
	ListTools(context.Context) ([]json.RawMessage, error)
}

type SignedCloser interface{ Close(context.Context) error }

// NewMintedUpstream joins the one-shot signed transport, literal output mask,
// and adapter closer into a launch-owned mcpgrant capability.
func NewMintedUpstream(adapter SignedAdapter, literals [][]byte, closer SignedCloser) (mcpgrant.MintedUpstream, error) {
	handle, err := NewHandle(adapter)
	if err != nil {
		return nil, ErrUnavailable
	}
	patterns := make([][]byte, 0, len(literals)*7)
	for _, literal := range literals {
		if len(literal) == 0 {
			continue
		}
		patterns = append(patterns, append([]byte(nil), literal...))
		if text := string(literal); utf8.Valid(literal) {
			patterns = append(patterns, []byte(text))
		}
		patterns = append(patterns,
			[]byte(base64.StdEncoding.EncodeToString(literal)),
			[]byte(base64.RawStdEncoding.EncodeToString(literal)),
			[]byte(base64.URLEncoding.EncodeToString(literal)),
			[]byte(base64.RawURLEncoding.EncodeToString(literal)),
			[]byte(hex.EncodeToString(literal)),
			[]byte(strings.ToUpper(hex.EncodeToString(literal))))
	}
	guard, err := outputguard.New(patterns)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &mintedUpstream{handle: handle, guard: guard, closer: closer}, nil
}

// NewJackMintedUpstream includes every private key and key identifier form in
// the mandatory output mask before constructing the one-shot capability.
func NewJackMintedUpstream(adapter SignedAdapter, binding mcpdirectory.JackBinding, closer SignedCloser) (mcpgrant.MintedUpstream, error) {
	literals := [][]byte{binding.Seed, binding.ServerKey, []byte(binding.UserKID), []byte(binding.ServerKID)}
	return NewMintedUpstream(adapter, literals, closer)
}

type mintedUpstream struct {
	mu     sync.Mutex
	handle *Handle
	guard  *outputguard.Snapshot
	closer SignedCloser
	closed bool
}

func (u *mintedUpstream) TakeTransport() (mcp.Transport, error) {
	if u == nil || u.handle == nil {
		return nil, ErrUnavailable
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, ErrUnavailable
	}
	return u.handle.TakeTransport()
}
func (u *mintedUpstream) OutputGuard() (*outputguard.Snapshot, error) {
	if u == nil {
		return nil, ErrUnavailable
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.guard == nil {
		return nil, ErrUnavailable
	}
	return u.guard, nil
}
func (u *mintedUpstream) Close(ctx context.Context) error {
	if u == nil || ctx == nil {
		return ErrUnavailable
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil
	}
	var transportErr error
	if u.handle != nil {
		u.handle.mu.Lock()
		taken := u.handle.taken
		u.handle.mu.Unlock()
		if taken {
			transportErr = closeTakenTransport(ctx, u.handle)
		}
	}
	var closerErr error
	if transportErr == nil && ctx.Err() != nil {
		transportErr = ErrUnavailable
	}
	if transportErr == nil && u.closer != nil {
		closerErr = u.closer.Close(ctx)
	}
	if transportErr == nil && closerErr == nil {
		u.closed = true
		u.guard = nil
	}
	if transportErr != nil || closerErr != nil {
		return ErrUnavailable
	}
	return nil
}
func closeTakenTransport(ctx context.Context, handle *Handle) error {
	// The transport owns connection shutdown; retain it so canceled joins can
	// be retried by a later Close call.
	return handle.closeTransport(ctx)
}

type Handle struct {
	mu      sync.Mutex
	adapter SignedAdapter
	taken   bool
	owner   *transport
}

func NewHandle(adapter SignedAdapter) (*Handle, error) {
	if adapter == nil {
		return nil, ErrUnavailable
	}
	v := reflect.ValueOf(adapter)
	if (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface || v.Kind() == reflect.Map || v.Kind() == reflect.Func || v.Kind() == reflect.Slice || v.Kind() == reflect.Chan) && v.IsNil() {
		return nil, ErrUnavailable
	}
	return &Handle{adapter: adapter}, nil
}

// TakeTransport transfers the adapter to one legacy MCP session.
func (h *Handle) TakeTransport() (mcp.Transport, error) {
	if h == nil {
		return nil, ErrUnavailable
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.taken || h.adapter == nil {
		return nil, ErrUnavailable
	}
	h.taken = true
	h.owner = &transport{adapter: h.adapter}
	return h.owner, nil
}

func (h *Handle) closeTransport(ctx context.Context) error {
	if h == nil || h.owner == nil {
		return nil
	}
	return h.owner.closeAndJoin(ctx)
}

func (t *transport) closeAndJoin(ctx context.Context) error {
	if t == nil || ctx == nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	t.mu.Lock()
	if !t.closed {
		t.closed = true
		if t.cancel != nil {
			t.cancel()
		}
	}
	activeDone, writesDone := t.activeDone, t.writesDone
	t.mu.Unlock()
	for _, done := range []<-chan struct{}{activeDone, writesDone} {
		if done == nil {
			continue
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ErrUnavailable
		}
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func (t *transport) Close() error {
	if t == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), operationBudget*2)
	defer cancel()
	if err := t.closeAndJoin(ctx); err != nil {
		return err
	}
	return nil
}

const operationBudget = 20 * time.Second

type transport struct {
	mu                sync.Mutex
	adapter           SignedAdapter
	connected, closed bool
	messages, active  int
	state             int
	cancel            context.CancelFunc
	activeDone        chan struct{}
	writes            int
	writesDone        chan struct{}
}

func (t *transport) Connect(ctx context.Context) (mcp.Connection, error) {
	if ctx == nil {
		return nil, ErrUnavailable
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.connected {
		return nil, ErrUnavailable
	}
	t.connected = true
	life, cancel := context.WithCancel(ctx)
	t.cancel = cancel
	t.activeDone = closedSignal()
	t.writesDone = closedSignal()
	return &connection{owner: t, ctx: life, incoming: make(chan jsonrpc.Message, mcpflow.MaxActive)}, nil
}

func closedSignal() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

type connection struct {
	owner    *transport
	ctx      context.Context
	mu       sync.Mutex
	closed   bool
	incoming chan jsonrpc.Message
}

func (c *connection) SessionID() string { return "" }
func (c *connection) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.owner.mu.Lock()
	c.owner.closed = true
	if c.owner.cancel != nil {
		c.owner.cancel()
	}
	activeDone := c.owner.activeDone
	writesDone := c.owner.writesDone
	c.owner.mu.Unlock()
	select {
	case <-activeDone:
	case <-time.After(operationBudget):
		return ErrUncertain
	}
	select {
	case <-writesDone:
	case <-time.After(operationBudget):
		return ErrUncertain
	}
	return nil
}
func (c *connection) Read(ctx context.Context) (jsonrpc.Message, error) {
	if ctx == nil {
		return nil, io.EOF
	}
	select {
	case <-ctx.Done():
		return nil, io.EOF
	case <-c.ctx.Done():
		return nil, io.EOF
	case msg, ok := <-c.incoming:
		if !ok || msg == nil {
			return nil, io.EOF
		}
		return msg, nil
	}
}
func (c *connection) Write(ctx context.Context, msg jsonrpc.Message) error {
	c.owner.mu.Lock()
	if c.owner.closed || c.ctx.Err() != nil {
		c.owner.mu.Unlock()
		return ErrClosed
	}
	if c.owner.writes == 0 {
		c.owner.writesDone = make(chan struct{})
	}
	c.owner.writes++
	c.owner.mu.Unlock()
	defer func() {
		c.owner.mu.Lock()
		c.owner.writes--
		if c.owner.writes == 0 {
			close(c.owner.writesDone)
		}
		c.owner.mu.Unlock()
	}()
	if ctx == nil {
		return ErrRefused
	}
	if req, ok := msg.(*jsonrpc.Request); ok {
		wire, err := jsonrpc.EncodeMessage(req)
		if err != nil || len(wire) > mcpflow.MaxRequest {
			return ErrRefused
		}
	}
	req, ok := msg.(*jsonrpc.Request)
	if !ok || req == nil || !req.ID.IsValid() {
		return c.write(ctx, msg)
	}
	if err := c.write(ctx, msg); err != nil {
		message := "signed MCP operation refused"
		if errors.Is(err, ErrUncertain) {
			message = ErrUncertain.Error()
		}
		response := &jsonrpc.Response{ID: req.ID, Error: &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: message}}
		select {
		case c.incoming <- response:
			return nil
		case <-c.ctx.Done():
			return io.EOF
		case <-ctx.Done():
			return nil
		default:
			return ErrClosed
		}
	}
	return nil
}

func (c *connection) write(ctx context.Context, msg jsonrpc.Message) error {
	req, ok := msg.(*jsonrpc.Request)
	if !ok {
		return ErrRefused
	}
	if !req.ID.IsValid() {
		// The SDK sends this when a call runs out of time. The call has its own
		// limit; an error here would end the session.
		if req.Method == "notifications/cancelled" {
			return nil
		}
		if req.Method != "notifications/initialized" {
			return ErrRefused
		}
		c.owner.mu.Lock()
		defer c.owner.mu.Unlock()
		if c.owner.closed || c.ctx.Err() != nil || c.owner.state != 1 || c.owner.messages >= mcpflow.MaxMessages {
			return ErrRefused
		}
		c.owner.messages++
		c.owner.state = 2
		return nil
	}
	// The MCP client omits params for an argument-less tools/list.
	if ctx == nil || req.Params == nil && req.Method != "tools/list" {
		return ErrRefused
	}
	if req.Method == "initialize" {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(req.Params, &p) != nil || !supportedLegacyVersion(p.ProtocolVersion) {
			return ErrRefused
		}
	}
	wire, err := jsonrpc.EncodeMessage(req)
	if err != nil || len(wire) > mcpflow.MaxRequest {
		return ErrRefused
	}
	c.owner.mu.Lock()
	if c.owner.closed || c.ctx.Err() != nil {
		c.owner.mu.Unlock()
		return ErrClosed
	}
	if c.owner.messages >= mcpflow.MaxMessages || c.owner.active+len(c.incoming) >= mcpflow.MaxActive {
		c.owner.mu.Unlock()
		return ErrClosed
	}
	switch c.owner.state {
	case 0:
		if req.Method != "initialize" {
			c.owner.mu.Unlock()
			return ErrRefused
		}
	case 2:
		if req.Method != "tools/list" && req.Method != "tools/call" {
			c.owner.mu.Unlock()
			return ErrRefused
		}
	case 1, 3:
		c.owner.mu.Unlock()
		return ErrRefused
	default:
		c.owner.mu.Unlock()
		return ErrRefused
	}
	if c.owner.active == 0 {
		c.owner.activeDone = make(chan struct{})
	}
	c.owner.active++
	c.owner.messages++
	if req.Method == "initialize" {
		c.owner.state = 3
	}
	c.owner.mu.Unlock()
	defer func() {
		c.owner.mu.Lock()
		c.owner.active--
		if c.owner.active == 0 {
			close(c.owner.activeDone)
		}
		c.owner.mu.Unlock()
	}()
	callCtx, cancel := context.WithTimeout(ctx, operationBudget)
	defer cancel()
	linked, stop := linkedContext(callCtx, c.ctx)
	defer stop()
	var result json.RawMessage
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		result, _ = json.Marshal(map[string]any{"protocolVersion": p.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "ssjack-signed", "version": "1"}})
	case "tools/list":
		var tools []json.RawMessage
		tools, err = c.owner.adapter.ListTools(linked)
		if err == nil {
			result, err = json.Marshal(map[string]any{"tools": tools})
		}
	case "tools/call":
		var p map[string]json.RawMessage
		if json.Unmarshal(req.Params, &p) != nil || len(p["name"]) == 0 {
			return ErrRefused
		}
		var name string
		if json.Unmarshal(p["name"], &name) != nil || name == "" || strings.HasPrefix(name, "jack.") {
			return ErrRefused
		}
		callParams := map[string]any{"name": name}
		if args, exists := p["arguments"]; exists {
			decoder := json.NewDecoder(bytes.NewReader(args))
			decoder.UseNumber()
			var value any
			if decoder.Decode(&value) != nil {
				return ErrRefused
			}
			callParams["arguments"] = value
		}
		err = c.owner.adapter.Invoke(linked, "tools/call", callParams, &result)
	default:
		return ErrRefused
	}
	if err != nil {
		message := "signed MCP operation refused"
		if mcpjack.IsUncertain(err) {
			message = ErrUncertain.Error()
		} else if errors.Is(err, mcpjack.ErrRoute) {
			message += ": the server could not be reached, the call was not sent; try again later"
		} else if errors.Is(err, mcpjack.ErrEncryption) {
			message += ": one side requires encryption and the other has it off; the owner can change it with ssjack jack encryption"
		}
		response := &jsonrpc.Response{ID: req.ID, Error: &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: message}}
		responseWire, marshalErr := jsonrpc.EncodeMessage(response)
		if marshalErr != nil || len(responseWire) > mcpflow.MaxResponse {
			return ErrRefused
		}
		select {
		case c.incoming <- response:
			return nil
		case <-linked.Done():
			return ErrUncertain
		}
	}
	response := &jsonrpc.Response{ID: req.ID, Result: append(json.RawMessage(nil), result...)}
	responseWire, marshalErr := jsonrpc.EncodeMessage(response)
	if marshalErr != nil || len(responseWire) > mcpflow.MaxResponse {
		response = &jsonrpc.Response{ID: req.ID, Error: &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "signed MCP response exceeds limit"}}
		responseWire, marshalErr = jsonrpc.EncodeMessage(response)
		if marshalErr != nil || len(responseWire) > mcpflow.MaxResponse {
			return ErrRefused
		}
	}
	select {
	case c.incoming <- response:
		if req.Method == "initialize" {
			c.owner.mu.Lock()
			if c.owner.state == 3 {
				c.owner.state = 1
			}
			c.owner.mu.Unlock()
		}
		return nil
	case <-linked.Done():
		return ErrUncertain
	}
}
func supportedLegacyVersion(version string) bool {
	switch version {
	case "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05":
		return true
	default:
		return false
	}
}

func decodeParams(raw json.RawMessage) any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return nil
	}
	return value
}
func linkedContext(parent, child context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(child, cancel)
	return ctx, func() { stop(); cancel() }
}

var _ mcp.Transport = (*transport)(nil)
var _ mcp.Connection = (*connection)(nil)
