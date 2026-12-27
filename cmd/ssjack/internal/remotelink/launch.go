// Package remotelink connects a session to remote MCP servers: the capability
// of each connection, its channel to the bridge, and the connections the owner
// attaches and detaches while the session runs.
package remotelink

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/sshtunnel"
)

// SignedMintFactory creates an owner-session-routed signed Jack grant.
type SignedMintFactory func(context.Context, mcpgrant.Record, mcpdirectory.JackBinding) (mcpgrant.MintedUpstream, error)

// InstallSignedMint lets capture issue signed connections for the owner database.
func InstallSignedMint(capture *mcpgrant.Capture, owner any) (SignedMintFactory, error) {
	factory := SignedMintFactoryFor(owner)
	if factory == nil || capture == nil || capture.SetSignedMint(factory) != nil {
		return nil, ErrUnsupportedLaunchKind
	}
	return factory, nil
}

// SignedMintFactoryFor returns nil when owner is not an owner database.
func SignedMintFactoryFor(owner any) SignedMintFactory {
	manager, ok := owner.(*ownerdb.Manager)
	if !ok || manager == nil {
		return nil
	}
	return func(ctx context.Context, _ mcpgrant.Record, binding mcpdirectory.JackBinding) (mcpgrant.MintedUpstream, error) {
		defer binding.Clear()
		fail := func() (mcpgrant.MintedUpstream, error) { return nil, ErrUnsupportedLaunchKind }
		if ctx == nil || ctx.Err() != nil {
			return fail()
		}
		route, tunnel, err := signedRoute(ctx, manager, binding)
		if err != nil {
			return fail()
		}
		closeTunnel := func() {
			if tunnel != nil {
				_ = tunnel.Close()
			}
		}
		seed := append([]byte(nil), binding.Seed...)
		serverKey := append([]byte(nil), binding.ServerKey...)
		defer clear(serverKey)
		signer, err := mcpjack.NewSeedSigner(seed)
		clear(seed)
		if err != nil {
			clear(serverKey)
			closeTunnel()
			return fail()
		}
		adapter, err := mcpjack.New(mcpjack.Config{Endpoint: binding.Endpoint(), Audience: binding.Audience, ServerKey: serverKey, Signer: signer, Route: route, Timeout: 30 * time.Second, Encryption: mcpdirectory.EncryptionMode(binding.Encryption)})
		clear(serverKey)
		if err != nil {
			signer.Close()
			closeTunnel()
			return fail()
		}
		closer := &signedTunnelCloser{tunnel: tunnel, signer: signer}
		upstream, err := mcpbridge.NewJackSignedMintedUpstream(adapter, binding, closer)
		if err != nil {
			_ = closer.Close(context.Background())
			return fail()
		}
		if ctx.Err() != nil {
			_ = upstream.Close(context.Background())
			return fail()
		}
		return upstream, nil
	}
}

// signedRoute opens the direct route of a binding, or its pinned SSH tunnel,
// which is opened again with the current state of the account when it ended.
func signedRoute(ctx context.Context, manager *ownerdb.Manager, binding mcpdirectory.JackBinding) (http.RoundTripper, *sshtunnel.Reopening, error) {
	if binding.Direct() {
		route, err := mcpjack.NewDirectRoute(binding.URL)
		return route, nil, err
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(binding.Port))
	tunnel, err := sshtunnel.NewReopening(ctx, func(ctx context.Context) (*sshtunnel.Tunnel, error) {
		_, status, _, err := manager.MetadataSnapshot()
		if err != nil || status.Pending || status.Err != nil {
			return nil, ErrUnsupportedLaunchKind
		}
		config, address, hostKeys, err := manager.AgentAccountSSHAt(status.Revision, binding.SSHServerID, binding.SSHAccount)
		if err != nil || config == nil || len(hostKeys) == 0 {
			return nil, ErrUnsupportedLaunchKind
		}
		return sshtunnel.Open(ctx, sshtunnel.Config{Address: address, ClientConfig: config, HostKeys: hostKeys, Target: target, MaxOpens: 4, OpenTimeout: 10 * time.Second, CloseGrace: 3 * time.Second})
	})
	if err != nil {
		return nil, nil, ErrUnsupportedLaunchKind
	}
	if ctx.Err() != nil {
		_ = tunnel.Close()
		return nil, nil, ErrUnsupportedLaunchKind
	}
	route, err := mcpjack.NewLoopbackRoute(target, tunnel.Dial)
	if err != nil {
		_ = tunnel.Close()
		return nil, nil, ErrUnsupportedLaunchKind
	}
	return route, tunnel, nil
}

type signedTunnelCloser struct {
	tunnel *sshtunnel.Reopening
	signer *mcpjack.SeedSigner
}

func (closer *signedTunnelCloser) Close(context.Context) error {
	if closer == nil {
		return nil
	}
	if closer.signer != nil {
		closer.signer.Close()
		closer.signer = nil
	}
	if closer.tunnel == nil {
		return nil
	}
	err := closer.tunnel.Close()
	closer.tunnel = nil
	return err
}

var ErrUnsupportedLaunchKind = errors.New("remote MCP launch capability unavailable")

// MapLaunchUpstream turns a minted capability into a handle of the bridge.
func MapLaunchUpstream(kind string, upstream mcpgrant.MintedUpstream) (mcpbridge.UpstreamHandle, error) {
	if upstream == nil {
		return nil, ErrUnsupportedLaunchKind
	}
	switch kind {
	case "generic":
		return &mcpbridge.LaunchUpstream{Upstream: upstream}, nil
	case "signed":
		return &mcpbridge.SignedLaunchUpstream{Upstream: upstream}, nil
	default:
		return nil, ErrUnsupportedLaunchKind
	}
}
