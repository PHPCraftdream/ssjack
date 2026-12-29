package remotemcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpfixturetest"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/wire"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// scriptedWriter owns entry witnesses, an in-write block, a held return gate,
// and the underlying close result; release is idempotent and single-owner.
type scriptedWriter struct {
	entries     chan struct{}
	block       chan struct{}
	returnGate  chan struct{}
	closeSignal chan struct{}

	blockOnce  sync.Once
	returnOnce sync.Once
	short      bool
	err        error
	closeErr   error

	writes     atomic.Int32
	closes     atomic.Int32
	active     atomic.Int32
	overlapped atomic.Bool
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	if w.active.Add(1) != 1 {
		w.overlapped.Store(true)
	}
	defer w.active.Add(-1)
	if w.entries != nil {
		w.entries <- struct{}{}
	}
	if w.block != nil {
		<-w.block
	}
	w.writes.Add(1)
	defer func() {
		if w.returnGate != nil {
			<-w.returnGate
		}
	}()
	if w.short {
		return len(p) - 1, nil
	}
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

func (w *scriptedWriter) Close() error {
	first := w.closes.Add(1) == 1
	if first {
		if w.block != nil {
			w.blockOnce.Do(func() { close(w.block) })
		}
		if w.closeSignal != nil {
			close(w.closeSignal)
		}
	}
	return w.closeErr
}

// release unblocks the gates exactly once; repeats and post-Close calls are no-ops.
func (w *scriptedWriter) release() {
	if w.block != nil {
		w.blockOnce.Do(func() { close(w.block) })
	}
	if w.returnGate != nil {
		w.returnOnce.Do(func() { close(w.returnGate) })
	}
}

func TestMCPStdioConnectionRefusesShortAndFailedWrites(t *testing.T) {
	failure := errors.New("synthetic owned write failure")
	for _, tt := range []struct {
		name   string
		writer *scriptedWriter
		want   error
	}{
		{"short", &scriptedWriter{short: true}, io.ErrShortWrite},
		{"failed", &scriptedWriter{err: failure}, failure},
	} {
		connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), tt.writer)
		if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); !errors.Is(err, tt.want) {
			t.Fatalf("%s owned write lost its exact fixed error: %v", tt.name, err)
		}
		if tt.writer.writes.Load() != 1 {
			t.Fatalf("%s underlying writer was not exercised exactly once", tt.name)
		}
	}
}

func TestMCPStdioConnectionRetainsGenuineCloseResult(t *testing.T) {
	closeRefusal := errors.New("synthetic owned close refusal")
	writer := &scriptedWriter{closeErr: closeRefusal}
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), writer)
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); err != nil {
		t.Fatalf("successful owned write was rejected: %v", err)
	}
	if err := connection.Close(); !errors.Is(err, closeRefusal) {
		t.Fatalf("owned close lost its retained result: %v", err)
	}
	if err := connection.Close(); !errors.Is(err, closeRefusal) {
		t.Fatalf("repeated owned close did not retain its result: %v", err)
	}
	if writer.closes.Load() != 1 {
		t.Fatal("repeated close re-closed the owned writer")
	}
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); !errors.Is(err, errMCPStdioWriterClosed) {
		t.Fatalf("write after close was not refused with the fixed error: %v", err)
	}
}

func TestMCPStdioConnectionSerializesContendedWrites(t *testing.T) {
	writer := &scriptedWriter{entries: make(chan struct{}, 4), block: make(chan struct{})}
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), writer)
	firstExited := make(chan struct{})
	secondExited := make(chan struct{})
	errs := make(chan error, 2)
	t.Cleanup(func() {
		writer.release()
		joinExited(t, firstExited, "first owned write worker did not exit")
		joinExited(t, secondExited, "second owned write worker did not exit")
	})
	// Pre-taking the write slot delays both launches behind the slot but does
	// not prove either goroutine reached the select before the slot returned;
	// entry coverage is scheduler-dependent.
	<-connection.writeToken
	go func() {
		defer close(firstExited)
		errs <- connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"})
	}()
	go func() {
		defer close(secondExited)
		errs <- connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"})
	}()
	connection.writeToken <- struct{}{}
	awaitSignal(t, writer.entries, "first owned write did not enter the underlying writer")
	select {
	case <-writer.entries:
		t.Fatal("second owned write entered the writer while the first held it")
	case <-time.After(50 * time.Millisecond):
	}
	if writer.overlapped.Load() {
		t.Fatal("concurrent owned writes overlapped inside the writer")
	}
	writer.release()
	if err := awaitSignal(t, errs, "first contended owned write did not return"); err != nil {
		t.Fatal(err)
	}
	if err := awaitSignal(t, errs, "second contended owned write did not return"); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, firstExited, "first owned write worker did not exit")
	awaitSignal(t, secondExited, "second owned write worker did not exit")
	if writer.overlapped.Load() {
		t.Fatal("contended owned writes overlapped before both completed")
	}
}

func TestMCPStdioConnectionCloseJoinsHeldWriteAndRetainsResult(t *testing.T) {
	closeRefusal := errors.New("synthetic owned close refusal")
	writer := &scriptedWriter{entries: make(chan struct{}, 8), block: make(chan struct{}), returnGate: make(chan struct{}), closeSignal: make(chan struct{}), closeErr: closeRefusal}
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), writer)
	const closers = 3
	writeExited := make(chan struct{})
	closeExited := make(chan struct{})
	closerExited := make(chan struct{}, closers-1)
	var closeLaunched atomic.Int32
	t.Cleanup(func() {
		writer.release()
		joinExited(t, writeExited, "held write worker did not exit")
		if n := int(closeLaunched.Load()); n > 0 {
			joinExited(t, closeExited, "first close worker did not exit")
			for i := 0; i < n-1; i++ {
				joinExited(t, closerExited, "concurrent close worker did not exit")
			}
		}
	})
	writeDone := make(chan error, 1)
	go func() {
		defer close(writeExited)
		writeDone <- connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"})
	}()
	awaitSignal(t, writer.entries, "owned write did not enter the blocked writer")
	closeDone := make(chan error, closers)
	closeLaunched.Add(1)
	go func() {
		defer close(closeExited)
		closeDone <- connection.Close()
	}()
	awaitSignal(t, writer.closeSignal, "owned close did not release the underlying writer")
	for i := 0; i < closers-1; i++ {
		closeLaunched.Add(1)
		go func() {
			defer func() { closerExited <- struct{}{} }()
			closeDone <- connection.Close()
		}()
	}
	select {
	case err := <-closeDone:
		t.Fatalf("a close returned before the held write returned: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	writer.release()
	for i := 0; i < closers; i++ {
		if err := awaitSignal(t, closeDone, "owned close did not join the held write"); !errors.Is(err, closeRefusal) {
			t.Fatalf("owned close lost its retained result: %v", err)
		}
	}
	if err := awaitSignal(t, writeDone, "held owned write did not return"); err != nil {
		t.Fatalf("admitted blocked write did not complete once released: %v", err)
	}
	if writer.closes.Load() != 1 {
		t.Fatal("owned writer was closed more than once")
	}
}

func TestMCPStdioConnectionRefusesTrackedResponseAfterClose(t *testing.T) {
	stream := []byte(`[{"jsonrpc":"2.0","method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]` + "\n")
	rawResponse := []byte(`{"jsonrpc":"2.0","id":2,"result":{}}`)
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(stream)), &scriptedWriter{})
	if _, err := connection.Read(context.Background()); err != nil {
		t.Fatalf("legacy batch head did not decode: %v", err)
	}
	if err := connection.Close(); err != nil {
		t.Fatalf("owned close failed: %v", err)
	}
	response, err := jsonrpc.DecodeMessage(rawResponse)
	if err != nil {
		t.Fatalf("synthetic tracked response did not decode: %v", err)
	}
	if err := connection.Write(context.Background(), response); !errors.Is(err, errMCPStdioWriterClosed) {
		t.Fatalf("tracked batch response after close was not refused with the fixed error: %v", err)
	}
	connection.batchMu.Lock()
	tracked := len(connection.batches)
	connection.batchMu.Unlock()
	if tracked != 1 {
		t.Fatalf("refused tracked response mutated batch state: %d entries", tracked)
	}
}

// Ordinary writes keep frame order and the ordinary shutdown results: two
// frames in order, Close nil, later writes refused with the fixed closed
// error, Close idempotent.
func TestMCPStdioConnectionOrdinaryShutdownKeepsOrderAndResults(t *testing.T) {
	buffer := &bytes.Buffer{}
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), nopWriteCloser{buffer})
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); err != nil {
		t.Fatalf("first ordinary write failed: %v", err)
	}
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "tools/list"}); err != nil {
		t.Fatalf("second ordinary write failed: %v", err)
	}
	frames := bytes.Split(buffer.Bytes(), []byte("\n"))
	if len(frames) != 3 || len(frames[0]) == 0 || len(frames[1]) == 0 || len(frames[2]) != 0 {
		t.Fatalf("ordinary writes did not produce exactly two newline frames: %q", buffer.String())
	}
	for i, want := range []string{"ping", "tools/list"} {
		message, err := jsonrpc.DecodeMessage(frames[i])
		if err != nil {
			t.Fatalf("frame %d did not decode: %v", i+1, err)
		}
		request, ok := message.(*jsonrpc.Request)
		if !ok || request.Method != want {
			t.Fatalf("frame %d = %#v, want method %q in order", i+1, message, want)
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatalf("ordinary close failed: %v", err)
	}
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); !errors.Is(err, errMCPStdioWriterClosed) {
		t.Fatalf("write after ordinary close = %v, want the fixed closed refusal", err)
	}
	if err := connection.Close(); err != nil {
		t.Fatalf("repeated ordinary close failed: %v", err)
	}
}

func TestMCPStdioConnectionRefusesAdmissionWhileShutdownHeld(t *testing.T) {
	writer := &scriptedWriter{entries: make(chan struct{}, 4), block: make(chan struct{}), returnGate: make(chan struct{}), closeSignal: make(chan struct{})}
	connection := newMCPStdioTransport(io.NopCloser(bytes.NewReader(nil)), writer)
	writeExited := make(chan struct{})
	closeExited := make(chan struct{})
	var closeLaunched atomic.Int32
	t.Cleanup(func() {
		writer.release()
		joinExited(t, writeExited, "held write worker did not exit")
		if closeLaunched.Load() == 1 {
			joinExited(t, closeExited, "close worker did not exit")
		}
	})
	writeDone := make(chan error, 1)
	go func() {
		defer close(writeExited)
		writeDone <- connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"})
	}()
	awaitSignal(t, writer.entries, "owned write did not enter the blocked writer")
	closeLaunched.Add(1)
	closeDone := make(chan error, 1)
	go func() {
		defer close(closeExited)
		closeDone <- connection.Close()
	}()
	awaitSignal(t, writer.closeSignal, "owned close did not release the underlying writer")
	select {
	case err := <-closeDone:
		t.Fatalf("shutdown returned while the admitted write was still held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := connection.Write(context.Background(), &jsonrpc.Request{Method: "ping"}); !errors.Is(err, errMCPStdioWriterClosed) {
		t.Fatalf("write admitted while shutdown was held lost the fixed refusal: %v", err)
	}
	writer.release()
	if err := awaitSignal(t, writeDone, "admitted held write did not return after release"); err != nil {
		t.Fatalf("admitted held write failed once released: %v", err)
	}
	if err := awaitSignal(t, closeDone, "owned close did not return"); err != nil {
		t.Fatalf("owned close failed: %v", err)
	}
	if writer.closes.Load() != 1 {
		t.Fatal("owned writer was closed more than once")
	}
}

// Regression for the 2026-11-15 drop: Claude Code probes stdio servers with
// server/discover before initialize and offers protocol 2025-11-25. The bridge
// must preserve the session while answering supported modern discovery requests.

// assertMethodNotFound checks one reply: the given ids, each carrying exactly
// the standard method-not-found error and no result.
func assertMethodNotFound(t *testing.T, line string, wantArray bool, wantIDs ...int64) {
	t.Helper()
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || (trimmed[0] == '[') != wantArray {
		t.Fatalf("refusal container mismatch: want array=%v got %q", wantArray, trimmed)
	}
	raws := []json.RawMessage{json.RawMessage(trimmed)}
	if wantArray {
		raws = nil
		if err := json.Unmarshal([]byte(trimmed), &raws); err != nil {
			t.Fatalf("refusal array did not decode: %q", trimmed)
		}
	}
	if len(raws) != len(wantIDs) {
		t.Fatalf("refusal carried %d responses, want %d: %q", len(raws), len(wantIDs), trimmed)
	}
	for i, raw := range raws {
		var envelope struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      int64           `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   *struct {
				Code    int64  `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatalf("refusal did not decode: %q", raw)
		}
		if envelope.JSONRPC != "2.0" || envelope.ID != wantIDs[i] || envelope.Result != nil || envelope.Error == nil || envelope.Error.Code != -32601 {
			t.Fatalf("refusal %d is not method-not-found for id %d: %q", i, wantIDs[i], raw)
		}
	}
}

func readRequest(t *testing.T, connection *mcpStdioConnection, method string, id any) {
	t.Helper()
	message, err := connection.Read(context.Background())
	if err != nil {
		t.Fatalf("read before %s failed: %v", method, err)
	}
	request, ok := message.(*jsonrpc.Request)
	if !ok || request.Method != method || request.ID.Raw() != id {
		t.Fatalf("connection yielded %#v, want %s with id %v", message, method, id)
	}
}

func TestMCPStdioConnectionPassesDiscoverAndDropsUnknownNotification(t *testing.T) {
	stream := strings.Join([]string{
		`{"jsonrpc":"2.0","id":7,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`,
		`{"jsonrpc":"2.0","id":8,"method":"ping"}`,
	}, "\n") + "\n"
	out := bytes.NewBuffer(nil)
	connection := newMCPStdioTransport(io.NopCloser(strings.NewReader(stream)), nopWriteCloser{out})
	readRequest(t, connection, "server/discover", int64(7))
	if out.Len() != 0 {
		t.Fatalf("connection refused discover before the SDK could handle it: %q", out.String())
	}
	readRequest(t, connection, "ping", int64(8))
	if out.Len() != 0 {
		t.Fatalf("connection replied to an admitted request: %q", out.String())
	}
	if _, err := connection.Read(context.Background()); err != io.EOF {
		t.Fatalf("connection did not end at EOF: %v", err)
	}
}

func TestMCPStdioConnectionRefusesEveryOutsideMethod(t *testing.T) {
	for i, method := range []string{"subscriptions/listen", "resources/list", "resources/read", "prompts/list", "completion/complete", "logging/setLevel", "$/arbitrary"} {
		id := int64(100 + i)
		stream := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q}`+"\n"+`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n", id, method)
		out := bytes.NewBuffer(nil)
		connection := newMCPStdioTransport(io.NopCloser(strings.NewReader(stream)), nopWriteCloser{out})
		readRequest(t, connection, "tools/list", int64(1))
		assertMethodNotFound(t, out.String(), false, id)
	}
}

func TestMCPStdioConnectionRefusalJoinsLegacyBatchReply(t *testing.T) {
	stream := `[{"jsonrpc":"2.0","id":2,"method":"resources/list"},{"jsonrpc":"2.0","id":3,"method":"ping"}]` + "\n" +
		`[{"jsonrpc":"2.0","id":4,"method":"prompts/list"}]` + "\n" + `{"jsonrpc":"2.0","id":5,"method":"ping"}` + "\n"
	out := bytes.NewBuffer(nil)
	connection := newMCPStdioTransport(io.NopCloser(strings.NewReader(stream)), nopWriteCloser{out})
	readRequest(t, connection, "ping", int64(3))
	if out.Len() != 0 {
		t.Fatalf("incomplete batch emitted a partial reply: %q", out.String())
	}
	id3, _ := jsonrpc.MakeID(float64(3))
	if err := connection.Write(context.Background(), &jsonrpc.Response{ID: id3, Result: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	var batch []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &batch); err != nil || len(batch) != 2 {
		t.Fatalf("mixed batch was not answered as one two-element array: %q", out.String())
	}
	assertMethodNotFound(t, string(batch[0]), false, 2)
	if !strings.Contains(string(batch[1]), `"id":3`) || !strings.Contains(string(batch[1]), `"result":{}`) {
		t.Fatalf("batch lost the supported call's result: %q", batch[1])
	}
	out.Reset()
	readRequest(t, connection, "ping", int64(5))
	assertMethodNotFound(t, out.String(), true, 4)
}

func TestMCPStdioConnectionInboundResponseStaysFatal(t *testing.T) {
	stream := `{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"
	connection := newMCPStdioTransport(io.NopCloser(strings.NewReader(stream)), nopWriteCloser{bytes.NewBuffer(nil)})
	if _, err := connection.Read(context.Background()); !errors.Is(err, errMCPStdioUnsupportedMethod) {
		t.Fatalf("inbound response was not refused: %v", err)
	}
}

func TestMCPStdioCauseNamesBridgeRefusals(t *testing.T) {
	for err, want := range map[error]string{
		errMCPStdioUnsupportedMethod:                      "unsupported-message",
		fmt.Errorf("read: %w", errMCPStdioInvalidMessage): "invalid-message",
		errMCPStdioMessageLimit:                           "stdio-limit",
		errMCPStdioMessageCountLimit:                      "stdio-limit",
		errMCPStdioConcurrentRead:                         "concurrent-read",
		io.EOF:                                            "eof",
	} {
		if got := stdioCause(err); got != want {
			t.Fatalf("stdioCause(%v) = %q, want %q", err, got, want)
		}
	}
	if got := stdioCause(nil); got != "none" {
		t.Fatalf("stdioCause(nil) = %q", got)
	}
}

// Raw legacy initialize requests remain supported for every initialize-era
// protocol version. Unknown versions fall back to the newest legacy version;
// discovery is exercised separately because a modern discover establishes
// request-scoped state and must not be followed by initialize.
func TestMCPStdioSDKLegacyInitializeNegotiatesVersions(t *testing.T) {
	for _, tc := range []struct{ offered, want string }{
		{mcpProtocol20241105, mcpProtocol20241105},
		{mcpProtocol20250326, mcpProtocol20250326},
		{mcpProtocol20250618, mcpProtocol20250618},
		{mcpProtocol20251125, mcpProtocol20251125},
		{mcpProtocol20260728, mcpProtocol20251125},
		{"2020-01-01", mcpProtocol20251125},
		{"2099-01-01", mcpProtocol20251125},
	} {
		t.Run(tc.offered, func(t *testing.T) {
			in, out, cancel, runErr := startStdioSDKFixture(t, "stdio-legacy-fixture")
			writeMCPFrame(t, in, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"`+tc.offered+`","capabilities":{"roots":{}},"clientInfo":{"name":"legacy-client","version":"1"}}}`)
			initialized := sdkCallResults(t, readMCPLine(t, out), false, 2)
			if initialized[2]["protocolVersion"] != tc.want {
				t.Fatalf("offered %s negotiated %v, want %s", tc.offered, initialized[2]["protocolVersion"], tc.want)
			}
			writeMCPFrame(t, in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			writeMCPFrame(t, in, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
			if _, ok := sdkCallResults(t, readMCPLine(t, out), false, 3)[3]["tools"]; !ok {
				t.Fatal("tools/list after initialize carried no tools field")
			}
			cancel()
			if err := awaitSignal(t, runErr, "owned server run did not join"); !errors.Is(err, context.Canceled) {
				t.Fatalf("session did not survive until the orderly cancellation: %v", err)
			}
		})
	}
}

// The transport's protocol surface is a fixed five-version list, newest first.
func TestBridgeDeclaresExactSDKProtocolVersionSurface(t *testing.T) {
	want := []string{mcpProtocol20260728, mcpProtocol20251125, mcpProtocol20250618, mcpProtocol20250326, mcpProtocol20241105}
	got := supportedMCPProtocols()
	if !slices.Equal(got, want) {
		t.Fatalf("supported MCP versions = %v, want exactly %v", got, want)
	}
	if sdk := mcp.SupportedProtocolVersions(); !slices.Equal(sdk, want) {
		t.Fatalf("pinned SDK versions = %v, want exactly %v", sdk, want)
	}
	for _, version := range want {
		if !supportedMCPProtocol(version) {
			t.Errorf("bridge does not admit advertised protocol version %s", version)
		}
	}
	if negotiatedMCPVersion(mcpProtocol20260728) != mcpProtocol20251125 || negotiatedMCPVersion("") != mcpProtocol20251125 || negotiatedMCPVersion("2020-01-01") != mcpProtocol20251125 {
		t.Error("stateless, empty, or unknown version did not negotiate to the latest initialize-era version")
	}
}

// runtimeChannel serves one channel from a real keeper runtime.
type runtimeChannel struct{ runtime *mcpbridge.Runtime }

func (h runtimeChannel) Describe(ctx context.Context) ([]byte, error) {
	request, err := wire.Encode(struct {
		Ordinal int `json:"ordinal"`
	}{})
	if err != nil {
		return nil, err
	}
	reply, handled := h.runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpDescribe, Data: request})
	var envelope mcpbridge.InventoryEnvelope
	if !handled || !reply.OK || wire.Decode(reply.Data, &envelope) != nil {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(envelope.Inventory), nil
}

func (h runtimeChannel) Call(ctx context.Context, tool string, raw []byte) ([]byte, error) {
	request, err := wire.Encode(mcpbridge.CallInput{Tool: tool, Arguments: string(raw)})
	if err != nil {
		return nil, err
	}
	reply, handled := h.runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: request})
	var output mcpbridge.CallOutput
	if !handled || !reply.OK || wire.Decode(reply.Data, &output) != nil {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(output.Result), nil
}

type pairHandle struct{ transport mcp.Transport }

func (h pairHandle) TakeTransport() (mcp.Transport, error) { return h.transport, nil }

func TestEveryToolListReflectsTheCurrentSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	upstream := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: "1"}, nil)
	add := func(name, description string) {
		upstream.AddTool(&mcp.Tool{Name: name, Description: description, InputSchema: map[string]any{"type": "object", "title": "synthetic-schema-title"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	}
	add("echo", "synthetic-later-value")
	serverSide, clientSide := mcpfixturetest.NewPair()
	upstreamSession, err := upstream.Connect(ctx, serverSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{pairHandle{clientSide}}, guard, func(context.Context) error { return nil },
		[]mcpdirectory.Binding{{ServerID: "s", AccountID: "a", ServerRevision: 1, AccountRevision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[outputguard.Snapshot]
	current.Store(guard)
	if err := runtime.BindOutputSource(func(context.Context) (*outputguard.Snapshot, error) {
		if snapshot := current.Load(); snapshot != nil {
			return snapshot, nil
		}
		return nil, outputguard.ErrGuard
	}); err != nil {
		t.Fatal(err)
	}
	channels, err := mcpchannel.Open(ctx, 1, time.Minute, func(int) mcpchannel.Handler { return runtimeChannel{runtime} })
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "bridge", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "local_tool", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	configureMCPStdioServer(server, ctx)
	registration := startRemoteMCPRegistration(ctx, channels.Descriptors(), server)
	serverIn, clientIn := io.Pipe()
	clientOut, serverOut := io.Pipe()
	runDone, serving := make(chan struct{}), false
	t.Cleanup(func() {
		cancel()
		_ = clientIn.Close()
		_ = clientOut.Close()
		_ = serverIn.Close()
		_ = serverOut.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = registration.Close(cleanup)
		_ = channels.Close(cleanup)
		_ = upstreamSession.Close()
		_ = runtime.Close(cleanup)
		if serving {
			select {
			case <-runDone:
			case <-cleanup.Done():
				t.Error("bridge server did not join")
			}
		}
	})
	select {
	case <-registration.done:
	case <-ctx.Done():
		t.Fatal("registration did not finish")
	}
	// Served after registration, so no list-changed notification interleaves.
	serving = true
	go func() {
		defer close(runDone)
		_ = server.Run(ctx, newMCPStdioTransport(serverIn, serverOut))
	}()
	id := int64(0)
	list := func() string {
		t.Helper()
		id++
		writeMCPFrame(t, clientIn, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{%s}}`, id, remoteMCPSubscriptionsTestMeta))
		line := readMCPLine(t, clientOut)
		sdkCallResults(t, line, false, id)
		if !strings.Contains(line, "local_tool") {
			t.Fatal("local tool is missing from the list")
		}
		return line
	}
	remote := mcpbridge.ToolNamespace(mcpdirectory.Binding{ServerID: "s", AccountID: "a", ServerRevision: 1, AccountRevision: 1})
	known := func(literal string) *outputguard.Snapshot {
		t.Helper()
		snapshot, err := outputguard.New([][]byte{[]byte(literal)})
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	first := list()
	if !strings.Contains(first, remote+"echo") || !strings.Contains(first, "synthetic-later-value") || !strings.Contains(first, "synthetic-schema-title") {
		t.Fatal("remote tool is missing its metadata")
	}
	add("late", "added upstream")
	current.Store(known("synthetic-later-value"))
	second := list()
	if !strings.Contains(second, remote+"echo") || !strings.Contains(second, outputguard.Marker) || strings.Contains(second, "synthetic-later-value") {
		t.Fatal("repeated list did not apply the current snapshot")
	}
	if strings.Contains(second, remote+"late") {
		t.Fatal("upstream added a tool mid-session")
	}
	current.Store(known("synthetic-schema-title"))
	if third := list(); strings.Contains(third, remote) || strings.Contains(third, "synthetic-schema-title") {
		t.Fatal("refused schema was served from a stored copy")
	}
	current.Store(nil)
	if unavailable := list(); strings.Contains(unavailable, remote) {
		t.Fatal("remote tools were listed without a snapshot")
	}
	current.Store(guard)
	if restored := list(); !strings.Contains(restored, remote+"echo") {
		t.Fatal("remote tool did not return with the snapshot")
	}
	registration.mu.Lock()
	registration.messages = maxRemoteMCPCalls
	registration.mu.Unlock()
	if exhausted := list(); strings.Contains(exhausted, remote) {
		t.Fatal("remote tools were listed past the request budget")
	}
}

type fixedChannel struct{}

func (fixedChannel) Describe(context.Context) ([]byte, error) {
	return []byte(`{"ordinal":0,"tools":[{"name":"pj_status","description":"x","schema":{"type":"object"}}]}`), nil
}

func (fixedChannel) Call(context.Context, string, []byte) ([]byte, error) {
	return []byte(`{"done":true}`), nil
}

// The expiry of a descriptor limits the first attachment, not the session.
func TestAttachedChannelOutlivesItsDescriptor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	channels, err := mcpchannel.Open(ctx, 2, 3*time.Second, func(int) mcpchannel.Handler { return fixedChannel{} })
	if err != nil {
		t.Fatal(err)
	}
	descriptors := channels.Descriptors()
	registration := startRemoteMCPRegistration(ctx, descriptors[:1], mcp.NewServer(&mcp.Implementation{Name: "bridge", Version: "1"}, nil))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = registration.Close(cleanup)
		_ = channels.Close(cleanup)
	})
	<-registration.done
	channel := registration.tools["pj_status"]
	if channel == nil {
		t.Fatal("the channel was not attached")
	}
	time.Sleep(time.Until(time.Unix(descriptors[0].ExpiresUnix, 0)) + 100*time.Millisecond)
	if !registration.beginCall() {
		t.Fatal("calls ended with the descriptor")
	}
	defer registration.endCall()
	if answer, err := channel.client.Call(ctx, "pj_status", []byte(`{}`)); err != nil || !strings.Contains(string(answer), "done") {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if tools, ok := registration.refresh(ctx, channel); !ok || len(tools) != 1 {
		t.Fatal("the tools cannot be listed any more")
	}
	if late, err := mcpchannel.Connect(ctx, descriptors[1]); err == nil {
		late.Close()
		t.Fatal("an expired descriptor was accepted")
	}
}

// echoAdapter offers one tool; the listing of the test gateway has two pages.
type echoAdapter struct{ *mcpjack.Adapter }

func (echoAdapter) ListTools(context.Context) ([]json.RawMessage, error) {
	return []json.RawMessage{json.RawMessage(`{"name":"echo","description":"x","inputSchema":{"type":"object"}}`)}, nil
}

type noCloser struct{}

func (noCloser) Close(context.Context) error { return nil }

// The way of a tool call from the harness to a real mcp-jack server: whatever
// happens to one call, the next one works.
func TestSignedConnectionSurvivesFailedCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	gateway := jackgateway.Start(t)
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	signer, err := mcpjack.NewSeedSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: signer.KID(), PublicKey: jack.EncodeBase64URL(signer.PublicKey()), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var down atomic.Bool
	target := fmt.Sprintf("127.0.0.1:%d", gateway.Port)
	route, err := mcpjack.NewLoopbackRoute(target, func(ctx context.Context, network, address string) (net.Conn, error) {
		if down.Load() {
			return nil, errors.New("connection refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://" + target + "/mcp", Audience: jackgateway.Audience, ServerKey: gateway.ServerKey, Signer: signer, Route: route, Timeout: 30 * time.Second, Encryption: "required"})
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := mcpbridge.NewSignedMintedUpstream(echoAdapter{adapter}, [][]byte{seed}, noCloser{})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{&mcpbridge.SignedLaunchUpstream{Upstream: upstream}}, guard, upstream.Close, []mcpdirectory.Binding{{ServerID: "s", AccountID: "a", ServerRevision: 1, AccountRevision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	channels, err := mcpchannel.Open(ctx, 1, time.Minute, func(int) mcpchannel.Handler { return runtimeChannel{runtime} })
	if err != nil {
		t.Fatal(err)
	}
	registration := startRemoteMCPRegistration(ctx, channels.Descriptors(), mcp.NewServer(&mcp.Implementation{Name: "bridge", Version: "1"}, nil))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if registration.Close(cleanup) != nil || channels.Close(cleanup) != nil || runtime.Close(cleanup) != nil {
			t.Error("the connection did not close")
		}
	})
	<-registration.done
	name := mcpbridge.ToolNamespace(mcpdirectory.Binding{ServerID: "s", AccountID: "a", ServerRevision: 1, AccountRevision: 1}) + "echo"
	channel := registration.tools[name]
	if channel == nil {
		t.Fatal("the tool was not registered")
	}
	tool := remoteMCPTool(registration, channel, name)
	call := func(ctx context.Context, text string) string {
		t.Helper()
		result, err := tool(ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: name, Arguments: json.RawMessage(`{"text":"` + text + `"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(result)
		return string(encoded)
	}
	works := func(after string) {
		t.Helper()
		if answer := call(ctx, "hello"); !strings.Contains(answer, "hello") || strings.Contains(answer, `"isError":true`) {
			t.Fatalf("after %s: %s", after, answer)
		}
	}
	works("the start")

	down.Store(true)
	if answer := call(ctx, "x"); !strings.Contains(answer, "the call was not sent") {
		t.Errorf("unreachable: %s", answer)
	}
	down.Store(false)
	works("an unreachable server")

	gateway.Restart(t, jackserver.EncryptionRequired)
	works("a restart of the server")

	gateway.Lose.Store(1)
	if answer := call(ctx, "x"); !strings.Contains(answer, "it may have taken effect") {
		t.Errorf("lost answer: %s", answer)
	}
	works("a lost answer")

	// Canceled by the user while the server works on it.
	entered, release := make(chan struct{}, 1), make(chan struct{})
	gateway.Received = func(arguments string) {
		if strings.Contains(arguments, "slow") {
			entered <- struct{}{}
			<-release
		}
	}
	callCtx, stop := context.WithCancel(ctx)
	returned := make(chan string, 1)
	go func() { returned <- call(callCtx, "slow") }()
	<-entered
	stop()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("a canceled call did not return")
	}
	close(release)
	works("a canceled call")

	// Calls at the same time wait for each other instead of failing.
	var together sync.WaitGroup
	for i := range 8 {
		together.Go(func() {
			if answer := call(ctx, fmt.Sprint("parallel-", i)); !strings.Contains(answer, fmt.Sprint("parallel-", i)) {
				t.Errorf("parallel call %d: %s", i, answer)
			}
		})
	}
	together.Wait()
}

// followUpstream is one attached connection with one tool.
type followUpstream struct{ ordinal int }

func (u followUpstream) Describe(context.Context) ([]byte, error) {
	return []byte(`{"ordinal":` + strconv.Itoa(u.ordinal) + `,"tools":[{"name":"mcp_netivri_status","description":"Status","schema":{"type":"object"}}]}`), nil
}

func (u followUpstream) Call(context.Context, string, []byte) ([]byte, error) {
	return []byte(`{"content":[{"type":"text","text":"from ` + strconv.Itoa(u.ordinal) + `"}]}`), nil
}

// lostUpstream is a connection whose server is away until tools are set.
type lostUpstream struct {
	mu    sync.Mutex
	tools []string
}

func (u *lostUpstream) set(tools ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.tools = tools
}

func (u *lostUpstream) Describe(context.Context) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.tools) == 0 {
		return nil, errors.New("no answer")
	}
	var tools []map[string]any
	for _, name := range u.tools {
		tools = append(tools, map[string]any{"name": name, "description": name, "schema": map[string]any{"type": "object"}})
	}
	return json.Marshal(map[string]any{"ordinal": 0, "tools": tools})
}

func (u *lostUpstream) Call(context.Context, string, []byte) ([]byte, error) {
	return []byte(`{"content":[]}`), nil
}

func TestFollowReadsToolsOfARenewedConnection(t *testing.T) {
	f := startFollow(t)
	server := &lostUpstream{}
	f.until("remote_exec")
	f.keeper.set([]int{0}, f.open(0, server)) // attached, but its tools cannot be read
	server.set("pc_a", "pc_b")
	f.keeper.renew(map[int]uint64{0: 1})
	f.until("pc_a", "pc_b", "remote_exec")
	// While the server is away its tools are hidden; the restarted one has others.
	server.set()
	f.until("remote_exec")
	server.set("pc_b", "pc_c")
	f.keeper.renew(map[int]uint64{0: 2})
	f.until("pc_b", "pc_c", "remote_exec")
	f.keeper.set([]int{})
	f.until("remote_exec")
}

// Without a renewal the channel is asked again at the next answer of the keeper.
func TestFollowAsksAgainWhenReadingToolsFailed(t *testing.T) {
	f := startFollow(t)
	server := &lostUpstream{}
	f.keeper.set([]int{0}, f.open(0, server))
	time.Sleep(200 * time.Millisecond)
	server.set("pc_a")
	f.until("pc_a", "remote_exec")
}

func TestFollowAddsAndRemovesTools(t *testing.T) {
	f := startFollow(t)
	f.until("remote_exec")
	f.keeper.set([]int{0}, f.open(0, followUpstream{0}))
	f.until("mcp_netivri_status", "remote_exec")
	if got := f.call(); got != "from 0" {
		t.Fatalf("call: %q", got)
	}
	f.keeper.set([]int{})
	f.until("remote_exec")
	// Attached again: the same names on a new channel.
	f.keeper.set([]int{1}, f.open(1, followUpstream{1}))
	f.until("mcp_netivri_status", "remote_exec")
	if got := f.call(); got != "from 1" {
		t.Fatalf("call after attaching again: %q", got)
	}
}
