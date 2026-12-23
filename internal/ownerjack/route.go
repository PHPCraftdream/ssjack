package ownerjack

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/sshtunnel"
)

// openRoute opens the route of a binding: directly to its address, or through
// the pinned SSH account. The provider is only asked for the second one.
// Before the first request nothing is sent to the mcp-jack server.
func openRoute(ctx context.Context, provider SSHProvider, binding mcpdirectory.JackBinding, timeout time.Duration) (http.RoundTripper, func(), error) {
	if binding.Direct() {
		route, err := mcpjack.NewDirectRoute(binding.URL)
		if err != nil {
			return nil, nil, ErrNoRoute
		}
		return route, func() {}, nil
	}
	if provider == nil {
		return nil, nil, ErrNoRoute
	}
	config, address, pins, err := provider.AgentSSH(ctx, binding.SSHServerID, binding.SSHAccount)
	if err != nil || config == nil || address == "" || len(pins) == 0 {
		return nil, nil, ErrNoRoute
	}
	u, err := url.Parse(binding.Endpoint())
	if err != nil {
		return nil, nil, ErrNoRoute
	}
	tunnel, err := sshtunnel.Open(ctx, sshtunnel.Config{Address: address, ClientConfig: config, HostKeys: pins, Target: u.Host, MaxOpens: 1, OpenTimeout: timeout})
	if err != nil {
		return nil, nil, ErrNoRoute
	}
	route, err := mcpjack.NewLoopbackRoute(u.Host, tunnel.Dial)
	if err != nil {
		_ = tunnel.Close()
		return nil, nil, ErrNoRoute
	}
	return route, func() { _ = tunnel.Close() }, nil
}
