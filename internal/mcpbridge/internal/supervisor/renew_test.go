package mcpbridge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpexchange"
	"github.com/PHPCraftdream/ssjack/internal/mcpflow"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

// absentHandle is a server that does not answer.
type absentHandle struct{}

func (absentHandle) TakeTransport() (mcp.Transport, error) { return nil, errors.New("no answer") }

func noGuard(t *testing.T) *outputguard.Snapshot {
	t.Helper()
	guard, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func keepOpen(context.Context) error { return nil }

func openRuntime(t *testing.T, handles ...UpstreamHandle) *Runtime {
	t.Helper()
	var bindings []mcpdirectory.Binding
	for i := range handles {
		bindings = append(bindings, binding(fmt.Sprintf("account-%d", i)))
	}
	r, err := Open(context.Background(), handles, noGuard(t), keepOpen, bindings)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func bounded(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRenewKeepsThePlaceAtTheLimit(t *testing.T) {
	ctx := bounded(t)
	handles := make([]UpstreamHandle, mcpdirectory.MaxSelections)
	for i := range handles {
		handles[i] = servedHandle{}
	}
	handles[7] = absentHandle{}
	r := openRuntime(t, handles...)
	if _, err := r.describe(ctx, 7); err == nil || !r.Unreached(7) {
		t.Fatalf("absent server: %v", err)
	}
	// Attempts that fail take no place and leave no open launch.
	var opened, closed atomic.Int32
	attempt := func(handle UpstreamHandle) error {
		t.Helper()
		opened.Add(1)
		once := false
		if err := r.Renew(ctx, 7, handle, binding("account-7"), Origin{Server: "pc", Account: "agent"}, noGuard(t), func(context.Context) error {
			if once {
				t.Error("a launch was closed twice")
			}
			once = true
			closed.Add(1)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return r.Refresh(ctx, 7)
	}
	for range 40 {
		if attempt(absentHandle{}) == nil || !r.Unreached(7) {
			t.Fatal("an absent server was accepted")
		}
	}
	if err := attempt(servedHandle{}); err != nil || r.Unreached(7) {
		t.Fatalf("the server that came back: %v", err)
	}
	if len(r.slots) != mcpdirectory.MaxSelections || r.Namespace(7) != "pc_" || opened.Load() != closed.Load()+1 {
		t.Fatalf("places %d, prefix %q, launches opened %d and closed %d", len(r.slots), r.Namespace(7), opened.Load(), closed.Load())
	}
	if err := r.Renew(ctx, 7, servedHandle{}, binding("account-7"), Origin{}, noGuard(t), keepOpen); !errors.Is(err, ErrBridge) {
		t.Fatalf("a working connection was replaced: %v", err)
	}
	if err := r.Close(ctx); err != nil || opened.Load() != closed.Load() {
		t.Fatalf("close: %v, launches opened %d and closed %d", err, opened.Load(), closed.Load())
	}
}

func TestDetachWinsOverRenew(t *testing.T) {
	ctx := bounded(t)
	r := openRuntime(t, absentHandle{}, absentHandle{})
	defer r.Close(ctx)
	for ordinal := range 2 {
		_, _ = r.describe(ctx, ordinal)
	}
	if err := r.Detach(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Renew(ctx, 0, servedHandle{}, binding("account-0"), Origin{}, noGuard(t), keepOpen); !errors.Is(err, ErrBridge) {
		t.Fatalf("a detached connection was opened again: %v", err)
	}
	// Detached while the server is being asked.
	conn := newTestConnection("")
	var closed atomic.Bool
	if err := r.Renew(ctx, 1, &testHandle{transport: &testTransport{conn}}, binding("account-1"), Origin{}, noGuard(t), func(context.Context) error { closed.Store(true); return nil }); err != nil {
		t.Fatal(err)
	}
	asked := make(chan error, 1)
	go func() { asked <- r.Refresh(ctx, 1) }()
	awaitSignal(t, conn.started, "the server was not asked")
	if err := r.Detach(ctx, 1); err != nil || !closed.Load() {
		t.Fatalf("detach: %v, launch closed %v", err, closed.Load())
	}
	if err := awaitSignal(t, asked, "asking did not end"); err == nil {
		t.Fatal("a detached connection gave tools")
	}
}

func TestRenewAfterAnOldConnectionThatClosedWithAnError(t *testing.T) {
	ctx := bounded(t)
	conn := newTestConnection("")
	conn.closeErr = errors.New("synthetic close failure")
	r := openRuntime(t, &testHandle{transport: &testTransport{conn}})
	canceledDescribeReply(t, r, conn)
	if err := r.Renew(ctx, 0, servedHandle{}, binding("account-0"), Origin{}, noGuard(t), keepOpen); err != nil {
		t.Fatal(err)
	}
	if err := r.Refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(ctx); err != nil {
		t.Fatalf("the replaced connection failed the shutdown: %v", err)
	}
}

func TestRenewWaitsForTheOldLaunch(t *testing.T) {
	ctx := bounded(t)
	r := openRuntime(t)
	refuse := true
	ordinal, err := r.Attach(absentHandle{}, binding("a"), Origin{}, noGuard(t), func(context.Context) error {
		if refuse {
			return errors.New("still busy")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.describe(ctx, ordinal)
	renew := func() error {
		return r.Renew(ctx, ordinal, servedHandle{}, binding("a"), Origin{}, noGuard(t), keepOpen)
	}
	if err := renew(); !errors.Is(err, ErrBridge) || !r.Unreached(ordinal) {
		t.Fatalf("renewed over an open launch: %v", err)
	}
	refuse = false
	if err := renew(); err != nil {
		t.Fatal(err)
	}
	if err := r.Refresh(ctx, ordinal); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshTakesNoPlaceOfACall(t *testing.T) {
	ctx := bounded(t)
	conn := newTestConnection("")
	r := openRuntime(t, &testHandle{transport: &testTransport{conn}})
	asked := make(chan error, 1)
	go func() { asked <- r.Refresh(ctx, 0) }()
	awaitSignal(t, conn.started, "the server was not asked")
	for i := range MaxActiveOperations {
		if !r.admit() {
			t.Fatalf("call %d was refused while a connection is opened again", i)
		}
	}
	if r.admit() {
		t.Fatal("the limit of calls is gone")
	}
	for range MaxActiveOperations {
		r.release()
	}
	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if awaitSignal(t, asked, "asking did not end") == nil {
		t.Fatal("a closed runtime gave tools")
	}
}

// TestPlainServerIsUsableAfterAFailedCall: a server without signatures loses its
// connection when a call breaks, runs out of time or is canceled; the call is
// not repeated, and the next one works after the renewal.
func TestPlainServerIsUsableAfterAFailedCall(t *testing.T) {
	defer func(budget time.Duration) { opBudget = budget }(opBudget)
	opBudget = 5 * time.Second
	for _, failure := range []string{"broken", "timeout", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			ctx := bounded(t)
			var calls atomic.Int32
			entered, release := make(chan struct{}, 1), make(chan struct{})
			server := mcp.NewServer(&mcp.Implementation{Name: "plain", Version: "1"}, nil)
			server.AddTool(&mcp.Tool{Name: "work", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if calls.Add(1) == 1 {
					entered <- struct{}{}
					<-release
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "worked"}}}, nil
			})
			web := httptest.NewTLSServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{JSONResponse: true}))
			defer web.Close()
			defer close(release)
			dial := func() UpstreamHandle {
				t.Helper()
				flow, err := mcpflow.New(context.Background(), web.Client().Transport, func(request *http.Request) (*http.Request, error) { return request, nil }, func() {})
				if err != nil {
					t.Fatal(err)
				}
				transport, err := mcpexchange.New(web.URL, &http.Client{Transport: flow, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
				if err != nil {
					t.Fatal(err)
				}
				return &testHandle{transport: transport}
			}
			r := openRuntime(t, dial())
			inventory, err := r.describe(ctx, 0)
			if err != nil || len(inventory.Tools) != 1 {
				t.Fatalf("describe: %+v %v", inventory, err)
			}
			input := CallInput{Tool: inventory.Tools[0].Name}

			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if failure == "timeout" {
				callCtx, cancel = context.WithTimeout(ctx, 300*time.Millisecond)
				defer cancel()
			}
			go func() {
				<-entered
				switch failure {
				case "broken":
					web.CloseClientConnections()
				case "canceled":
					cancel()
				}
			}()
			out, err := r.call(callCtx, input)
			if err != nil || !strings.Contains(out.Result, "may have taken effect") || !r.Unreached(0) {
				t.Fatalf("failed call: %+v %v, unreached %v", out, err, r.Unreached(0))
			}
			awaitSignal(t, r.Lost(), "the lost connection was not reported")
			if out, err := r.call(ctx, input); err != nil || !strings.Contains(out.Result, "was not sent") {
				t.Fatalf("call without a connection: %+v %v", out, err)
			}
			if err := r.Renew(ctx, 0, dial(), binding("account-0"), Origin{}, noGuard(t), keepOpen); err != nil {
				t.Fatal(err)
			}
			if err := r.Refresh(ctx, 0); err != nil {
				t.Fatal(err)
			}
			if out, err := r.call(ctx, input); err != nil || !strings.Contains(out.Result, "worked") {
				t.Fatalf("next call: %+v %v", out, err)
			}
			if calls.Load() != 2 {
				t.Fatalf("the server got %d calls, want the failed one and the next one", calls.Load())
			}
			if err := r.Close(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
