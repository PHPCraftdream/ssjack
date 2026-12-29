// Package mcpbridge supervises one confirmed remote MCP launch inside the
// startup process, exposing only three bounded keeper operations to the child
// bridge and holding no credential knowledge of its own.
package mcpbridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
)

// Keeper operations the child bridge process may request. Nothing else is
// handled, so the model-facing surface is closed by construction.
const (
	OpBindings = "mcp_remote_bindings"
	OpDescribe = "mcp_remote_describe"
	OpCall     = "mcp_remote_call"
)

const (
	MaxInventoryTools    = 64
	MaxUpstreamToolName  = 48
	MaxToolDescription   = 4096
	MaxSchemaBytes       = 16 << 10
	MaxInventoryBytes    = 192 << 10
	MaxMaskNodes         = 8192
	MaxArgumentsBytes    = 48 << 10
	MaxUpstreamArguments = 56 << 10
	MaxResultBytes       = 64 << 10
	MaxActiveOperations  = 4
	MaxRuntimeMessages   = 1 << 20
	OpBudget             = 20 * time.Second
	ConnectWait          = 18 * time.Second
	DisconnectBudget     = time.Minute
	MaxOriginPrefix      = 384
	// MaxListedDescription bounds a delivered description: origin prefix plus server text.
	MaxListedDescription = MaxOriginPrefix + MaxToolDescription
	maxOriginName        = 64
)

var (
	errUnavailable = errors.New("remote MCP connection is not available")
	errShutdown    = errors.New("remote MCP bridge is shutting down")
	errInventory   = errors.New("remote MCP inventory is unavailable")
	errUnknownTool = errors.New("unknown remote MCP tool for this connection")
	errArguments   = errors.New("remote MCP tool arguments are invalid or too large")
	errCallFailed  = errors.New("remote MCP tool call failed")
	errResultSize  = errors.New("remote MCP result is too large to deliver")
	ErrBridge      = errors.New("remote MCP bridge cleanup did not complete")
)

var (
	opBudget    = OpBudget
	connectWait = ConnectWait
)

type BindingsOutput struct {
	Ordinals []int `json:"ordinals"`
}
type InventoryTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}
type InventoryOutput struct {
	Ordinal int             `json:"ordinal"`
	Tools   []InventoryTool `json:"tools"`
}
type InventoryEnvelope struct {
	Inventory string `json:"inventory"`
}
type CallInput struct {
	Ordinal   int    `json:"ordinal"`
	Tool      string `json:"tool"`
	Arguments string `json:"arguments,omitempty"`
}
type CallOutput struct {
	Result string `json:"result"`
}

// Origin names one binding as the owner database records it.
type Origin struct{ Server, Account string }

// originPrefix is the fixed, server-independent head of every tool description.
func originPrefix(origin Origin) string {
	return "[ssjack: remote tool of server " + originName(origin.Server) + ", account " + originName(origin.Account) +
		" (owner database names). The text after this bracket comes from that remote server.] "
}

func originName(name string) string {
	var clean strings.Builder
	for _, r := range name {
		if !unicode.IsPrint(r) || strings.ContainsRune(`[]"\`, r) {
			continue
		}
		if clean.Len()+len(string(r)) > maxOriginName {
			break
		}
		clean.WriteRune(r)
	}
	return strconv.Quote(clean.String())
}

// maxNamespace keeps every upstream name within the 64 of a tool name.
const maxNamespace = 64 - MaxUpstreamToolName

var nameBreaks = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func namePart(name string) string {
	return strings.Trim(nameBreaks.ReplaceAllString(name, "-"), "-_")
}

// freeNamespace is the tool name prefix of a binding next to the others: the
// server as the owner names it, with the account when that is taken, else a
// digest of the binding. No prefix starts another, so tool names cannot meet.
func freeNamespace(others []*slot, binding mcpdirectory.Binding, origin Origin) string {
	server := namePart(origin.Server)
	for _, name := range []string{server, server + "-" + namePart(origin.Account)} {
		prefix := strings.TrimRight(name[:min(len(name), maxNamespace-1)], "-_") + "_"
		taken := func(s *slot) bool {
			return !s.detached && (strings.HasPrefix(s.namespace, prefix) || strings.HasPrefix(prefix, s.namespace))
		}
		if server != "" && !slices.ContainsFunc(others, taken) {
			return prefix
		}
	}
	return bindingNamespace(binding)
}

// ToolNamespace is the default tool name prefix of one binding, used when its
// owner gave no usable name.
func ToolNamespace(binding mcpdirectory.Binding) string { return bindingNamespace(binding) }

type slot struct {
	origin         string
	namespace      string // tool name prefix; fixed before the first describe
	binding        mcpdirectory.Binding
	handle         UpstreamHandle
	closeLaunch    func(context.Context) error // nil for a launch of the start; guarded by Runtime.mu
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	failed         bool
	unreached      bool // the connection is lost and may be opened again
	renewed        bool // took the place of a lost connection
	detached       bool // guarded by Runtime.mu
	initStarted    bool
	initDone       chan struct{}
	initErr        error
	session        *mcp.ClientSession
	conn           mcp.Connection
	tools          []InventoryTool
	upstreamNames  []string
	inventoryReady bool
	ioGate         chan struct{}
	closeOnce      sync.Once
	closeDone      chan struct{}
	closeStarted   chan struct{}
	closeErr       error
}

func bindingNamespace(binding mcpdirectory.Binding) string {
	identity := fmt.Sprintf("%d:%s|%d:%s|%d|%d", len(binding.ServerID), binding.ServerID, len(binding.AccountID), binding.AccountID, binding.ServerRevision, binding.AccountRevision)
	digest := sha256.Sum256([]byte(identity))
	return "mcp" + hex.EncodeToString(digest[:6]) + "_"
}

// lateCaptureClose publishes a connection captured by the initializing client
// and closes it immediately when slot shutdown already began, unblocking a
// wedged Client.Connect. The close error is retained under the slot mutex.
func (s *slot) lateCaptureClose(conn mcp.Connection) {
	if conn == nil {
		return
	}
	s.mu.Lock()
	s.conn = conn
	lateClose := false
	select {
	case <-s.closeStarted:
		lateClose = true
	default:
	}
	s.mu.Unlock()
	if !lateClose {
		return
	}
	if closeErr := conn.Close(); closeErr != nil {
		s.mu.Lock()
		s.addCloseErrLocked(closeErr)
		s.mu.Unlock()
	}
}

// addCloseErrLocked joins close errors once each, so an error seen both by the
// observing connection and by the closer that received it is retained once.
func (s *slot) addCloseErrLocked(errs ...error) {
	for _, err := range errs {
		if err != nil && !errors.Is(s.closeErr, err) {
			s.closeErr = errors.Join(s.closeErr, err)
		}
	}
}

// observedConn records the error of every Close of the upstream connection,
// whoever calls it. The SDK closes a connection itself when its handshake
// fails and discards that error, so only the connection can keep it.
type observedConn struct {
	mcp.Connection
	slot *slot
}

func (c observedConn) Write(ctx context.Context, message jsonrpc.Message) error {
	err := c.Connection.Write(ctx, message)
	request, ok := message.(*jsonrpc.Request)
	if !ok || request.Method != discoverMethod || err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &jsonrpc.Error{Code: -32005, Message: "remote MCP discovery refused"}
}

func (c observedConn) Close() error {
	err := c.Connection.Close()
	if err != nil {
		c.slot.mu.Lock()
		c.slot.addCloseErrLocked(err)
		c.slot.mu.Unlock()
	}
	return err
}
