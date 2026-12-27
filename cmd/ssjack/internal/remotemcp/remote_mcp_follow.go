package remotemcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	mcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// follow applies the connections the owner attaches and detaches while the
// session runs; the server then tells the client that its tool list changed.
func (r *remoteMCPRegistration) follow(ctx context.Context, control mcpchannel.Descriptor, server *mcp.Server) {
	operation, cancel := context.WithTimeout(ctx, mcpchannel.ExchangeBudget)
	client, err := mcpchannel.Connect(operation, control)
	cancel()
	if err != nil || client == nil || !r.retain(client) {
		return
	}
	var seen uint64
	// A channel is one use; its session id tells whether it was taken.
	taken := map[string]bool{}
	for ctx.Err() == nil {
		input, err := json.Marshal(mcpchannel.ChangesInput{Seen: seen})
		if err != nil {
			return
		}
		data, err := client.Call(ctx, mcpchannel.ChangesTool, input)
		var state mcpchannel.Changes
		if err != nil || json.Unmarshal(data, &state) != nil {
			if ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "Changes of the remote MCP connections no longer reach this session.")
			}
			return
		}
		// Retired first: a connection attached again has the same tool names.
		r.retire(server, state.Active)
		var added []remoteInventory
		for _, descriptor := range state.Added {
			if taken[descriptor.Session] {
				continue
			}
			taken[descriptor.Session] = true
			added = append(added, r.fetch(ctx, descriptor))
		}
		if ctx.Err() == nil {
			r.add(server, added)
		}
		seen = state.Generation
	}
}

// retire removes the tools of every channel whose ordinal is not active.
func (r *remoteMCPRegistration) retire(server *mcp.Server, active []int) {
	var names []string
	gone := map[*remoteChannel]bool{}
	r.mu.Lock()
	for name, channel := range r.tools {
		if !slices.Contains(active, channel.ordinal) {
			names = append(names, name)
			gone[channel] = true
			delete(r.tools, name)
		}
	}
	r.mu.Unlock()
	if len(names) != 0 {
		server.RemoveTools(names...)
	}
	for channel := range gone {
		channel.client.Close()
	}
}
