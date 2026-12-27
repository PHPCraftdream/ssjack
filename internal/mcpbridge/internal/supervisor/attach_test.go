package mcpbridge

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

// servedHandle is an upstream with one tool whose description is description.
type servedHandle struct{ description string }

func (h servedHandle) TakeTransport() (mcp.Transport, error) {
	server := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "status", Description: h.description, InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	client, serve := mcp.NewInMemoryTransports()
	if _, err := server.Connect(context.Background(), serve, nil); err != nil {
		return nil, err
	}
	return client, nil
}

func binding(account string) mcpdirectory.Binding {
	return mcpdirectory.Binding{ServerID: "server", AccountID: account, ServerRevision: 1, AccountRevision: 1}
}

func describeData(r *Runtime, data string) wire.Reply {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reply, _ := r.Handle(ctx, wire.Request{Operation: OpDescribe, Data: data})
	return reply
}

func ordinalData(t *testing.T, ordinal int) string {
	t.Helper()
	data, err := wire.Encode(ordinalInput{Ordinal: ordinal})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAttachAndDetach(t *testing.T) {
	empty, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := outputguard.New([][]byte{[]byte("attached-secret-value")})
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	closeLaunch := func(context.Context) error { closed.Add(1); return nil }
	r, err := Open(context.Background(), nil, empty, closeLaunch, nil)
	if err != nil {
		t.Fatal(err)
	}

	first, err := r.Attach(servedHandle{"has attached-secret-value inside"}, binding("a"), Origin{Server: "netivri", Account: "agent"}, secret, closeLaunch)
	if err != nil || first != 0 {
		t.Fatalf("%d %v", first, err)
	}
	reply := describeData(r, ordinalData(t, first))
	if reply.Error != "" || !strings.Contains(reply.Data, "netivri") || !strings.Contains(reply.Data, "status") {
		t.Fatalf("describe: %+v", reply)
	}
	if strings.Contains(reply.Data, "attached-secret-value") {
		t.Fatal("the secret of the attached launch was not masked")
	}
	if _, err := r.Attach(servedHandle{}, binding("a"), Origin{}, empty, closeLaunch); !errors.Is(err, ErrBridge) {
		t.Fatalf("attached twice: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.Detach(ctx, first); err != nil {
		t.Fatal(err)
	}
	if reply := describeData(r, ordinalData(t, first)); reply.Error == "" {
		t.Fatal("a detached binding answered")
	}
	again, err := r.Attach(servedHandle{}, binding("a"), Origin{}, empty, closeLaunch)
	if err != nil || again != 1 {
		t.Fatalf("attach again: %d %v", again, err)
	}
	if reply := describeData(r, ordinalData(t, again)); reply.Error != "" {
		t.Fatalf("describe: %+v", reply)
	}
	if err := r.Detach(ctx, 7); !errors.Is(err, ErrBridge) {
		t.Fatalf("detach of nothing: %v", err)
	}

	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if closed.Load() != 3 {
		t.Fatalf("%d launches closed, want the initial and two attached", closed.Load())
	}
	if _, err := r.Attach(servedHandle{}, binding("b"), Origin{}, empty, closeLaunch); !errors.Is(err, ErrBridge) {
		t.Fatalf("attached to a closed runtime: %v", err)
	}
}

func TestAttachRefuses(t *testing.T) {
	empty, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	closeLaunch := func(context.Context) error { return nil }
	r, err := Open(context.Background(), nil, empty, closeLaunch, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	refused := func(name string, _ int, err error) {
		if !errors.Is(err, ErrBridge) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ordinal, err := r.Attach(nil, binding("a"), Origin{}, empty, closeLaunch)
	refused("no handle", ordinal, err)
	ordinal, err = r.Attach(servedHandle{}, mcpdirectory.Binding{}, Origin{}, empty, closeLaunch)
	refused("no binding", ordinal, err)
	ordinal, err = r.Attach(servedHandle{}, binding("a"), Origin{}, nil, closeLaunch)
	refused("no guard", ordinal, err)
	for i := range mcpdirectory.MaxSelections {
		if _, err := r.Attach(servedHandle{}, binding(strings.Repeat("a", i+1)), Origin{}, empty, closeLaunch); err != nil {
			t.Fatal(i, err)
		}
	}
	ordinal, err = r.Attach(servedHandle{}, binding("one too many"), Origin{}, empty, closeLaunch)
	refused("limit", ordinal, err)
}
