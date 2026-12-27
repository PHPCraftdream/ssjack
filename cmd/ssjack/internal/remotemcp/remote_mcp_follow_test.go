package remotemcp

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	mcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
)

// followKeeper plays the keeper: the control channel reports what the test set.
type followKeeper struct {
	mu      sync.Mutex
	state   mcpchannel.Changes
	changed chan struct{}
}

func (k *followKeeper) set(active []int, added ...mcpchannel.Descriptor) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.state = mcpchannel.Changes{Generation: k.state.Generation + 1, Active: active, Added: added}
	close(k.changed)
	k.changed = make(chan struct{})
}

func (k *followKeeper) Describe(context.Context) ([]byte, error) { return []byte("{}"), nil }

func (k *followKeeper) Call(ctx context.Context, _ string, raw []byte) ([]byte, error) {
	var input mcpchannel.ChangesInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return nil, err
	}
	k.mu.Lock()
	changed, same := k.changed, k.state.Generation == input.Seen
	k.mu.Unlock()
	if same {
		select {
		case <-changed:
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return json.Marshal(k.state)
}

// followUpstream is one attached connection with one tool.
type followUpstream struct{ ordinal int }

func (u followUpstream) Describe(context.Context) ([]byte, error) {
	return []byte(`{"ordinal":` + strconv.Itoa(u.ordinal) + `,"tools":[{"name":"mcp_netivri_status","description":"Status","schema":{"type":"object"}}]}`), nil
}

func (u followUpstream) Call(context.Context, string, []byte) ([]byte, error) {
	return []byte(`{"content":[{"type":"text","text":"from ` + strconv.Itoa(u.ordinal) + `"}]}`), nil
}

func TestFollowAddsAndRemovesTools(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	open := func(ordinal int, handler mcpchannel.Handler) mcpchannel.Descriptor {
		t.Helper()
		set, err := mcpchannel.OpenAt(ctx, ordinal, 1, time.Minute, func(int) mcpchannel.Handler { return handler })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = set.Close(context.Background()) })
		return set.Descriptors()[0]
	}
	keeper := &followKeeper{changed: make(chan struct{}), state: mcpchannel.Changes{Active: []int{}}}
	control := open(mcpchannel.ControlOrdinal, keeper)

	server := mcp.NewServer(&mcp.Implementation{Name: "ssjack", Version: "test"}, nil)
	server.AddTool(&mcp.Tool{Name: "remote_exec", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	registration := startRemoteMCPRegistration(ctx, []mcpchannel.Descriptor{control}, server)
	defer func() {
		if err := registration.Close(ctx); err != nil {
			t.Error(err)
		}
	}()

	notified := make(chan struct{}, 16)
	client := mcp.NewClient(&mcp.Implementation{Name: "harness", Version: "test"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { notified <- struct{}{} },
	})
	serve, connect := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serve, nil); err != nil {
		t.Fatal(err)
	}
	session, err := client.Connect(ctx, connect, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	names := func() []string {
		t.Helper()
		listing, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, tool := range listing.Tools {
			found = append(found, tool.Name)
		}
		slices.Sort(found)
		return found
	}
	until := func(want ...string) {
		t.Helper()
		for {
			if slices.Equal(names(), want) {
				return
			}
			select {
			case <-notified:
			case <-ctx.Done():
				t.Fatalf("tools %v, want %v", names(), want)
			}
		}
	}
	call := func() string {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "mcp_netivri_status"})
		if err != nil || len(result.Content) != 1 {
			t.Fatalf("%+v %v", result, err)
		}
		text, _ := result.Content[0].(*mcp.TextContent)
		return text.Text
	}

	until("remote_exec")
	keeper.set([]int{0}, open(0, followUpstream{0}))
	until("mcp_netivri_status", "remote_exec")
	if got := call(); got != "from 0" {
		t.Fatalf("call: %q", got)
	}
	keeper.set([]int{})
	until("remote_exec")
	// Attached again: the same names on a new channel.
	keeper.set([]int{1}, open(1, followUpstream{1}))
	until("mcp_netivri_status", "remote_exec")
	if got := call(); got != "from 1" {
		t.Fatalf("call after attaching again: %q", got)
	}
}
