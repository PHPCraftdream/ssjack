package signedkind

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/mcpflow"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeSigned struct {
	mu         sync.Mutex
	calls      []string
	fail       error
	failMethod string
	lastParams any
}

func (f *fakeSigned) Invoke(ctx context.Context, method string, params, out any) error {
	f.mu.Lock()
	f.calls = append(f.calls, method)
	err := f.fail
	if err != nil && f.failMethod != "" && f.failMethod != method {
		err = nil
	}
	f.mu.Unlock()
	if err != nil {
		return err
	}
	switch method {
	case "initialize":
		b, _ := json.Marshal(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake", "version": "1"}})
		_ = json.Unmarshal(b, out)
	case "tools/list":
	case "tools/call":
		f.mu.Lock()
		f.lastParams = params
		f.mu.Unlock()
		b := []byte(`{"content":[{"type":"text","text":"ok"}]}`)
		_ = json.Unmarshal(b, out)
	}
	return nil
}
func (f *fakeSigned) ListTools(context.Context) ([]json.RawMessage, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "tools/list")
	err := f.fail
	if err != nil && f.failMethod != "" && f.failMethod != "tools/list" {
		err = nil
	}
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return []json.RawMessage{json.RawMessage(`{"name":"ok","inputSchema":{"type":"object"}}`)}, nil
}

type blockingSigned struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	calls   []string
}

func (f *blockingSigned) Invoke(ctx context.Context, method string, _ any, out any) error {
	f.mu.Lock()
	f.calls = append(f.calls, method)
	f.mu.Unlock()
	if method == "initialize" {
		close(f.entered)
		select {
		case <-f.release:
		case <-ctx.Done():
			return ctx.Err()
		}
		b, _ := json.Marshal(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "blocking", "version": "1"}})
		_ = json.Unmarshal(b, out)
	}
	return nil
}

func (f *blockingSigned) ListTools(ctx context.Context) ([]json.RawMessage, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "tools/list")
	f.mu.Unlock()
	f.once.Do(func() { close(f.entered) })
	select {
	case <-f.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type multiBlocking struct {
	entered chan struct{}
	release chan struct{}
}

func (f *multiBlocking) Invoke(ctx context.Context, _ string, _ any, _ any) error {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	select {
	case <-f.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (f *multiBlocking) ListTools(ctx context.Context) ([]json.RawMessage, error) {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	select {
	case <-f.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestMintedUpstreamGuardSingleUseAndCloseRetryJoin(t *testing.T) {
	literal := []byte{0xab, 0xcd, 0x01}
	closer := &testSignedCloser{}
	upstream, err := NewMintedUpstream(&fakeSigned{}, [][]byte{literal}, closer)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := upstream.OutputGuard()
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range [][]byte{literal, []byte(hex.EncodeToString(literal)), []byte(strings.ToUpper(hex.EncodeToString(literal)))} {
		if !guardMasks(t, guard, encoded) {
			t.Fatalf("guard did not mask %q", encoded)
		}
	}
	transport, err := upstream.TakeTransport()
	if err != nil || transport == nil {
		t.Fatal("first TakeTransport failed")
	}
	if again, err := upstream.TakeTransport(); err == nil || again != nil {
		t.Fatal("second TakeTransport was not refused")
	}
	owner := upstream.(*mintedUpstream).handle.owner
	owner.mu.Lock()
	owner.activeDone = make(chan struct{})
	joined := owner.activeDone
	owner.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := upstream.Close(ctx); err != ErrUnavailable {
		t.Fatal("timed-out transport join did not fail with fixed error")
	}
	if closer.calls != 0 {
		t.Fatal("closer ran before the transport joined")
	}
	close(joined)
	joinCtx, joinCancel := context.WithTimeout(context.Background(), time.Second)
	defer joinCancel()
	if err := upstream.Close(joinCtx); err != nil || closer.calls != 1 {
		t.Fatal("transport close retry did not join before closer")
	}
}

type testSignedCloser struct{ calls int }

func (c *testSignedCloser) Close(context.Context) error { c.calls++; return nil }

func guardMasks(t *testing.T, guard *outputguard.Snapshot, value []byte) bool {
	t.Helper()
	var output bytes.Buffer
	writer, err := outputguard.NewWriter(guard, &output)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(value); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.String() == outputguard.Marker
}

func TestTransportRejectsRequestsWhileToolOperationInProgress(t *testing.T) {
	f := &multiBlocking{entered: make(chan struct{}, mcpflow.MaxActive), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(f.release) }) }
	defer release()
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := conn.(*connection)
	if err := c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "init"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	writes := make(chan error, mcpflow.MaxActive)
	for i := 0; i < mcpflow.MaxActive; i++ {
		id := transportTestID(t, "active-"+strconv.Itoa(i))
		go func() {
			writes <- c.Write(ctx, &jsonrpc.Request{ID: id, Method: "tools/list", Params: json.RawMessage(`{}`)})
		}()
	}
	for i := 0; i < mcpflow.MaxActive; i++ {
		select {
		case <-f.entered:
		case <-ctx.Done():
			t.Fatal("active operations did not fill admission")
		}
	}
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "overflow"), Method: "tools/call", Params: json.RawMessage(`{"name":"ok"}`)}); err != ErrClosed {
		t.Fatalf("operation beyond MaxActive: %v", err)
	}
	release()
	for i := 0; i < mcpflow.MaxActive; i++ {
		select {
		case err := <-writes:
			if err != nil {
				t.Fatalf("active write: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("active write failed to join")
		}
	}
	for i := 0; i < mcpflow.MaxActive; i++ {
		if _, err := c.Read(ctx); err != nil {
			t.Fatalf("read response %d: %v", i, err)
		}
	}
}

func transportTestID(t *testing.T, v string) jsonrpc.ID {
	t.Helper()
	id, err := jsonrpc.MakeID(v)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSupportedLegacyVersion(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"} {
		if !supportedLegacyVersion(version) {
			t.Errorf("supportedLegacyVersion(%q) = false", version)
		}
	}
	for _, version := range []string{"2026-07-28", ""} {
		if supportedLegacyVersion(version) {
			t.Errorf("supportedLegacyVersion(%q) = true", version)
		}
	}
}

func TestTransportEnforcesInitializationState(t *testing.T) {
	f := &fakeSigned{}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := h.TakeTransport()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*connection)
	for _, method := range []string{"tools/list", "tools/call"} {
		req := &jsonrpc.Request{ID: transportTestID(t, "one"), Method: method, Params: json.RawMessage(`{}`)}
		if err := c.write(ctx, req); err != ErrRefused {
			t.Fatalf("%s before initialize: %v", method, err)
		}
	}
	initialize := &jsonrpc.Request{ID: transportTestID(t, "two"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}
	if err := c.write(ctx, initialize); err != nil {
		t.Fatal(err)
	}
	initializeResponse, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read initialize response: %v", err)
	}
	if response, ok := initializeResponse.(*jsonrpc.Response); !ok || response.ID != initialize.ID {
		t.Fatalf("initialize response = %#v", initializeResponse)
	}
	if err := c.write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	if err := c.write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != ErrRefused {
		t.Fatalf("duplicate initialized notification: %v", err)
	}
	for _, method := range []string{"initialize", "notifications/anything"} {
		req := &jsonrpc.Request{ID: transportTestID(t, "three"), Method: method, Params: json.RawMessage(`{}`)}
		if err := c.write(ctx, req); err != ErrRefused {
			t.Fatalf("%s after initialization: %v", method, err)
		}
	}
}

func TestTransportAdmissionCountsQueuedResponses(t *testing.T) {
	f := &fakeSigned{}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := h.TakeTransport()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*connection)
	defer c.Close()
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "one"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}); err != nil {
		t.Fatal(err)
	}
	initializeResponse, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read initialize response: %v", err)
	}
	response, ok := initializeResponse.(*jsonrpc.Response)
	if !ok || response.ID != transportTestID(t, "one") {
		t.Fatalf("initialize response = %#v", initializeResponse)
	}
	if err := c.write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < mcpflow.MaxActive; i++ {
		if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, strconv.Itoa(i+2)), Method: "tools/list", Params: json.RawMessage(`{}`)}); err != nil {
			t.Fatalf("queued response %d: %v", i, err)
		}
	}
	if err := c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "99"), Method: "tools/list", Params: json.RawMessage(`{}`)}); err != ErrClosed {
		t.Fatalf("request beyond queued-response limit: %v", err)
	}
}

func TestActualMCPClientSessionSignedTransport(t *testing.T) {

	f := &fakeSigned{}
	h, _ := NewHandle(f)
	tr, _ := h.TakeTransport()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	list, err := session.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 {
		t.Fatalf("list=%v err=%v", list, err)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "ok", Arguments: map[string]any{}})
	if err != nil || result == nil {
		t.Fatalf("call=%v err=%v", result, err)
	}
}

func TestGatewayBackedSignedTransportSession(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(userSeed); err != nil {
		t.Fatal(err)
	}
	signer, err := mcpjack.NewSeedSigner(userSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()

	var mu sync.Mutex
	requests := 0
	methods := make([]string, 0, 2)
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8181", func(context.Context, string, string) (net.Conn, error) {
		clientConn, peerConn := net.Pipe()
		go func() {
			defer peerConn.Close()
			req, readErr := http.ReadRequest(bufio.NewReader(peerConn))
			if readErr != nil {
				return
			}
			defer req.Body.Close()
			body, readErr := io.ReadAll(req.Body)
			if readErr != nil {
				t.Errorf("read request body: %v", readErr)
				return
			}
			auth, authErr := jack.ParseRequestAuth(req.Header.Values("Jack-Auth"))
			if authErr != nil {
				t.Errorf("parse Jack-Auth: %v", authErr)
				return
			}
			var rpc struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Method  string          `json:"method"`
				Params  json.RawMessage `json:"params"`
			}
			if json.Unmarshal(body, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.Method == "" {
				t.Errorf("invalid MCP request body: %s", body)
				return
			}
			if rpc.Method != "notifications/initialized" && len(rpc.ID) == 0 {
				t.Errorf("missing MCP request id: %s", body)
				return
			}
			mu.Lock()
			requests++
			methods = append(methods, rpc.Method)
			mu.Unlock()
			if rpc.Method != "tools/list" && rpc.Method != "tools/call" {
				t.Errorf("unexpected gateway method %q", rpc.Method)
				return
			}
			var result any
			switch rpc.Method {
			case "tools/list":
				result = map[string]any{"tools": []any{
					map[string]any{"name": "jack.native", "description": "internal protocol tool", "inputSchema": map[string]any{"type": "object"}},
					map[string]any{"name": "ordinary.echo", "description": "ordinary tool", "inputSchema": map[string]any{"type": "object"}},
				}}
			case "tools/call":
				var params struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(rpc.Params, &params) != nil || params.Name != "ordinary.echo" {
					t.Errorf("unexpected call params: %s", rpc.Params)
					return
				}
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "completed"}}, "isError": false}
			default:
				t.Errorf("unexpected gateway method %q", rpc.Method)
				return
			}
			responseBody, marshalErr := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(rpc.ID), "result": result})
			if marshalErr != nil {
				t.Errorf("marshal response: %v", marshalErr)
				return
			}
			ts := time.Now().Unix()
			kid := jack.KeyID(serverPub)
			sig := ed25519.Sign(serverPriv, []byte(jack.ResponseSigningString(http.StatusOK, auth.Sig, kid, ts, responseBody)))
			responseAuth := jack.FormatResponseAuth(jack.ResponseAuth{Kid: kid, TS: ts, Sig: jack.EncodeBase64URL(sig)})
			_, _ = io.WriteString(peerConn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(responseBody))+"\r\nJack-Auth: "+responseAuth+"\r\nConnection: close\r\n\r\n"+string(responseBody))
		}()
		return clientConn, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8181/mcp", Audience: "signed-transport-test", ServerKey: serverPub, Signer: signer, Route: route, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := NewHandle(adapter)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handle.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "signed-kind-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Tools) != 1 || listed.Tools[0].Name != "ordinary.echo" {
		t.Fatalf("filtered inventory = %#v", listed.Tools)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "ordinary.echo", Arguments: map[string]any{}})
	if err != nil || result == nil || len(result.Content) != 1 {
		t.Fatalf("ordinary call result=%#v err=%v", result, err)
	}
	mu.Lock()
	before := requests
	mu.Unlock()
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "jack.native", Arguments: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "signed MCP operation refused") {
		t.Fatalf("protocol-tool call error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != before {
		t.Fatalf("protocol-tool call reached gateway: requests before=%d after=%d methods=%v", before, requests, methods)
	}
	if before != 2 || strings.Join(methods, ",") != "tools/list,tools/call" {
		t.Fatalf("gateway requests=%d methods=%v", before, methods)
	}
}

func TestActualMCPClientRejectsUnsupportedProtocolVersion(t *testing.T) {
	f := &fakeSigned{}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*connection)
	if err := c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "unsupported"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2026-07-28"}`)}); err != nil {
		t.Fatalf("unsupported initialize write = %v, want refusal response queued", err)
	}
	message, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	response, ok := message.(*jsonrpc.Response)
	if !ok || response.ID != transportTestID(t, "unsupported") || response.Error == nil || response.Error.Error() != "signed MCP operation refused" {
		t.Fatalf("unsupported initialize response = %#v", message)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Fatalf("unsupported initialize reached adapter: %v", f.calls)
	}
}

func TestTransportInitializeIsLocalAndRejectsUnsupportedVersion(t *testing.T) {
	f := &fakeSigned{}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*connection)
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "unsupported"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2026-07-28"}`)}); err != ErrRefused {
		t.Fatalf("unsupported initialize = %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("initialize reached adapter: %v", f.calls)
	}
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "legacy"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}); err != nil {
		t.Fatal(err)
	}
	msg, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	response := msg.(*jsonrpc.Response)
	var result map[string]json.RawMessage
	if err := json.Unmarshal(response.Result, &result); err != nil {
		t.Fatal(err)
	}
	if string(result["capabilities"]) != `{"tools":{}}` || !strings.Contains(string(result["serverInfo"]), "ssjack-signed") {
		t.Fatalf("local initialize response=%s", response.Result)
	}
}

func TestTransportPreservesCallNumbersAndOmittedArguments(t *testing.T) {
	f := &fakeSigned{}
	h, _ := NewHandle(f)
	tr, _ := h.TakeTransport()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, _ := tr.Connect(ctx)
	c := conn.(*connection)
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "init"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}); err != nil {
		t.Fatal(err)
	}
	initializeResponse, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read initialize response: %v", err)
	}
	if response, ok := initializeResponse.(*jsonrpc.Response); !ok || response.ID != transportTestID(t, "init") {
		t.Fatalf("initialize response = %#v", initializeResponse)
	}
	if err := c.write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "number"), Method: "tools/call", Params: json.RawMessage(`{"name":"ok","arguments":{"integer":9007199254740993,"decimal":1.234567890123456789,"exponent":1.2e+30}}`)}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	params := f.lastParams
	f.mu.Unlock()
	captured, ok := params.(map[string]any)
	if !ok {
		t.Fatalf("captured params type=%T", params)
	}
	args, ok := captured["arguments"].(map[string]any)
	if !ok {
		t.Fatalf("captured arguments type=%T", captured["arguments"])
	}
	for key, want := range map[string]string{"integer": "9007199254740993", "decimal": "1.234567890123456789", "exponent": "1.2e+30"} {
		n, ok := args[key].(json.Number)
		if !ok || n.String() != want {
			t.Errorf("arguments[%q]=(%T)%v, want exact json.Number %s", key, args[key], args[key], want)
		}
	}
	if len(f.calls) != 1 || f.calls[0] != "tools/call" {
		t.Fatalf("calls=%v", f.calls)
	}
	if _, err := c.Read(ctx); err != nil {
		t.Fatalf("read number response: %v", err)
	}
	if err := c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "omitted"), Method: "tools/call", Params: json.RawMessage(`{"name":"ok"}`)}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 {
		t.Fatalf("calls=%v", f.calls)
	}
	if _, err := c.Read(ctx); err != nil {
		t.Fatalf("read omitted-arguments response: %v", err)
	}
}
func TestCloseCancelsAndJoinsActiveWrite(t *testing.T) {
	f := &blockingSigned{entered: make(chan struct{}), release: make(chan struct{})}
	defer f.once.Do(func() { close(f.release) })
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*connection)
	if err := c.write(ctx, &jsonrpc.Request{ID: transportTestID(t, "init"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18"}`)}); err != nil {
		t.Fatal(err)
	}
	initializeResponse, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read initialize response: %v", err)
	}
	if response, ok := initializeResponse.(*jsonrpc.Response); !ok || response.ID != transportTestID(t, "init") {
		t.Fatalf("initialize response = %#v", initializeResponse)
	}
	if err := c.write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- c.Write(ctx, &jsonrpc.Request{ID: transportTestID(t, "active"), Method: "tools/list", Params: json.RawMessage(`{}`)})
	}()
	select {
	case <-f.entered:
	case <-ctx.Done():
		t.Fatal("adapter tools/list did not start")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Close did not join cancelled write")
	}
	// Close joined the write path; the result value is the caller's concern.
	select {
	case <-writeDone:
	case <-time.After(time.Second):
		t.Fatal("Write still running after Close returned")
	}
}
func TestHandleTakeTransportAndConnectAreSingleUse(t *testing.T) {
	h, err := NewHandle(&fakeSigned{})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := h.TakeTransport(); err == nil || again != nil {
		t.Fatalf("second TakeTransport = (%v, %v), want nil transport and refusal", again, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if again, err := tr.Connect(ctx); err == nil || again != nil {
		t.Fatalf("second Connect = (%v, %v), want nil connection and refusal", again, err)
	}
}

func TestUncertainAdapterFailureIsFixedAndNotReplayed(t *testing.T) {
	f := &fakeSigned{fail: mcpjack.ErrUncertain, failMethod: "tools/call"}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "ok", Arguments: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "do not replay") {
		t.Fatalf("CallTool error = %v, want uncertain do-not-replay response", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 1 || f.calls[0] != "tools/call" {
		t.Fatalf("adapter calls = %v, want exactly one tools/call", f.calls)
	}
}

func TestErrorResponsesKeepMCPClientSessionAlive(t *testing.T) {
	f := &fakeSigned{fail: mcpjack.ErrSignedRejection, failMethod: "tools/list"}
	h, err := NewHandle(f)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	_, err = session.ListTools(ctx, nil)
	if err == nil {
		t.Fatal("expected fixed failure")
	}
	f.mu.Lock()
	calls := append([]string(nil), f.calls...)
	f.mu.Unlock()
	if len(calls) != 1 || calls[0] != "tools/list" {
		t.Fatalf("calls=%v", calls)
	}
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "ok", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("call after ListTools failure: %v", err)
	}
}

type mismatchedAdapter struct{}

func (mismatchedAdapter) Invoke(context.Context, string, any, any) error {
	return mcpjack.ErrEncryption
}
func (mismatchedAdapter) ListTools(context.Context) ([]json.RawMessage, error) {
	return nil, mcpjack.ErrEncryption
}

func TestEncryptionMismatchTellsTheOwnerWhatToChange(t *testing.T) {
	handle, err := NewHandle(mismatchedAdapter{})
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handle.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.ListTools(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "ssjack jack encryption") {
		t.Errorf("tools/list: %v", err)
	}
}

func TestConnectionLivesAsLongAsTheSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	opened, err := (&transport{}).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	life := opened.(*connection).ctx
	if _, limited := life.Deadline(); limited {
		t.Error("the connection ends before the session")
	}
	cancel()
	<-life.Done()
}
