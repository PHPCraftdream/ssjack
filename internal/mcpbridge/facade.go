// Package mcpbridge supervises one confirmed remote MCP launch inside the
// startup process, exposing only three bounded keeper operations to the child
// bridge and holding no credential knowledge of its own.
package mcpbridge

import (
	"context"

	supervisor "github.com/PHPCraftdream/ssjack/internal/mcpbridge/internal/supervisor"
	signedkind "github.com/PHPCraftdream/ssjack/internal/mcpbridge/internal/supervisor/signedkind"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Keeper operations the child bridge process may request.
const (
	OpBindings = supervisor.OpBindings
	OpDescribe = supervisor.OpDescribe
	OpCall     = supervisor.OpCall
)

const (
	MaxInventoryTools    = supervisor.MaxInventoryTools
	MaxUpstreamToolName  = supervisor.MaxUpstreamToolName
	MaxToolDescription   = supervisor.MaxToolDescription
	MaxSchemaBytes       = supervisor.MaxSchemaBytes
	MaxInventoryBytes    = supervisor.MaxInventoryBytes
	MaxMaskNodes         = supervisor.MaxMaskNodes
	MaxArgumentsBytes    = supervisor.MaxArgumentsBytes
	MaxUpstreamArguments = supervisor.MaxUpstreamArguments
	MaxResultBytes       = supervisor.MaxResultBytes
	RuntimeLease         = supervisor.RuntimeLease
	MaxActiveOperations  = supervisor.MaxActiveOperations
	MaxRuntimeMessages   = supervisor.MaxRuntimeMessages
	OpBudget             = supervisor.OpBudget
	ConnectWait          = supervisor.ConnectWait
	DisconnectBudget     = supervisor.DisconnectBudget
	MaxListedDescription = supervisor.MaxListedDescription
)

var ErrBridge = supervisor.ErrBridge

type (
	UpstreamHandle    = supervisor.UpstreamHandle
	LaunchUpstream    = supervisor.LaunchUpstream
	Runtime           = supervisor.Runtime
	BindingsOutput    = supervisor.BindingsOutput
	InventoryTool     = supervisor.InventoryTool
	InventoryOutput   = supervisor.InventoryOutput
	InventoryEnvelope = supervisor.InventoryEnvelope
	CallInput         = supervisor.CallInput
	CallOutput        = supervisor.CallOutput
	Origin            = supervisor.Origin
	OutputSource      = supervisor.OutputSource
)

// SignedLaunchUpstream transfers signed transports directly, without the
// streamable-client exchange conversion used for generic HTTP transports.
type SignedLaunchUpstream struct{ Upstream mcpgrant.MintedUpstream }

// Signed marks a server whose identity is pinned; only such servers get secrets.
func (*SignedLaunchUpstream) Signed() {}

func (handle *SignedLaunchUpstream) TakeTransport() (mcp.Transport, error) {
	if handle == nil || handle.Upstream == nil {
		return nil, ErrBridge
	}
	return handle.Upstream.TakeTransport()
}

// SignedAdapter is the narrow adapter contract for the signed MCP transport.
type SignedAdapter = signedkind.SignedAdapter
type SignedCloser = signedkind.SignedCloser

// NewSignedMintedUpstream creates a launch-owned signed upstream capability.
func NewSignedMintedUpstream(adapter SignedAdapter, literals [][]byte, closer SignedCloser) (mcpgrant.MintedUpstream, error) {
	return signedkind.NewMintedUpstream(adapter, literals, closer)
}

// NewJackSignedMintedUpstream includes all binding key literals in its guard.
func NewJackSignedMintedUpstream(adapter SignedAdapter, binding mcpdirectory.JackBinding, closer SignedCloser) (mcpgrant.MintedUpstream, error) {
	return signedkind.NewJackMintedUpstream(adapter, binding, closer)
}

// ToolNamespace is the tool name prefix of one binding.
func ToolNamespace(binding mcpdirectory.Binding) string { return supervisor.ToolNamespace(binding) }

func Open(parent context.Context, handles []UpstreamHandle, guard *outputguard.Snapshot, closeLaunch func(context.Context) error, bindings []mcpdirectory.Binding) (*Runtime, error) {
	return supervisor.Open(parent, handles, guard, closeLaunch, bindings)
}
