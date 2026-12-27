package mcpbridge

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var toolNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)

func (r *Runtime) slotAt(ordinal int) (*slot, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ordinal < 0 || ordinal >= len(r.slots) {
		return nil, false
	}
	return r.slots[ordinal], true
}

// CloseBinding retires one borrowed binding; Runtime.Close retains the launch owner until every binding joins.
func (r *Runtime) CloseBinding(ctx context.Context, ordinal int) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrBridge
	}
	s, ok := r.slotAt(ordinal)
	if !ok {
		return ErrBridge
	}
	r.failBinding(s)
	s.mu.Lock()
	started := s.initStarted
	s.mu.Unlock()
	if !started {
		return nil
	}
	if !waitSignal(ctx, s.closeDone) {
		return ErrBridge
	}
	s.mu.Lock()
	closeErr := s.closeErr
	s.mu.Unlock()
	if closeErr != nil {
		return ErrBridge
	}
	return nil
}

func cloneValue(value any, depth int) (any, error) {
	if depth > 32 {
		return nil, errInventory
	}
	switch v := value.(type) {
	case map[string]any:
		copyMap := make(map[string]any, len(v))
		for key, item := range v {
			cloned, err := cloneValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			copyMap[key] = cloned
		}
		return copyMap, nil
	case []any:
		copySlice := make([]any, len(v))
		for i, item := range v {
			cloned, err := cloneValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			copySlice[i] = cloned
		}
		return copySlice, nil
	default:
		return value, nil
	}
}

func (r *Runtime) describe(ctx context.Context, ordinal int) (InventoryOutput, error) {
	opCtx, stop := context.WithTimeout(ctx, opBudget)
	defer stop()
	if r.ctx.Err() != nil {
		return InventoryOutput{}, errShutdown
	}
	s, ok := r.slotAt(ordinal)
	if !ok {
		return InventoryOutput{}, errUnavailable
	}
	s.mu.Lock()
	ready, failed, cached := s.inventoryReady, s.failed, s.tools
	s.mu.Unlock()
	if failed {
		return InventoryOutput{}, errInventory
	}
	if ready {
		return r.present(opCtx, s, ordinal, cached)
	}
	// No upstream contact without a current snapshot.
	if _, err := r.currentGuard(opCtx); err != nil {
		return InventoryOutput{}, errInventory
	}
	if err := r.ensureSession(opCtx, s); err != nil {
		s.markUnreached()
		return InventoryOutput{}, errInventory
	}
	if !r.acquireIO(opCtx, s) {
		return InventoryOutput{}, errInventory
	}
	defer releaseIO(s)
	s.mu.Lock()
	if s.inventoryReady {
		cached = s.tools
		s.mu.Unlock()
		return r.present(opCtx, s, ordinal, cached)
	}
	session := s.session
	s.mu.Unlock()
	if session == nil {
		return InventoryOutput{}, errInventory
	}
	listing, err := session.ListTools(opCtx, nil)
	if err != nil {
		s.markUnreached()
		r.failBinding(s)
		return InventoryOutput{}, errInventory
	}
	if listing == nil || listing.NextCursor != "" || len(listing.Tools) == 0 || len(listing.Tools) > MaxInventoryTools {
		r.failBinding(s)
		return InventoryOutput{}, errInventory
	}
	// A server whose tools already carry its name does not get it twice.
	namespace := s.namespace
	if !slices.ContainsFunc(listing.Tools, func(tool *mcp.Tool) bool { return tool == nil || !strings.HasPrefix(tool.Name, s.namespace) }) {
		namespace = ""
	}
	tools := make([]InventoryTool, 0, len(listing.Tools))
	names := make([]string, 0, len(listing.Tools))
	seen := make(map[string]struct{}, len(listing.Tools))
	for _, tool := range listing.Tools {
		if tool == nil || len(tool.Name) > MaxUpstreamToolName || !toolNamePattern.MatchString(tool.Name) || len(tool.Description) > MaxToolDescription {
			r.failBinding(s)
			return InventoryOutput{}, errInventory
		}
		if _, exists := seen[tool.Name]; exists {
			r.failBinding(s)
			return InventoryOutput{}, errInventory
		}
		seen[tool.Name] = struct{}{}
		schema, decodeErr := normalizeJSON(tool.InputSchema, MaxSchemaBytes)
		if decodeErr != nil {
			r.failBinding(s)
			return InventoryOutput{}, errInventory
		}
		schemaMap, ok := schema.(map[string]any)
		if !ok || schemaMap["type"] != "object" {
			r.failBinding(s)
			return InventoryOutput{}, errInventory
		}
		name := namespace + tool.Name
		if len(name) > 64 {
			r.failBinding(s)
			return InventoryOutput{}, errInventory
		}
		tools = append(tools, InventoryTool{Name: name, Description: tool.Description, Schema: schemaMap})
		names = append(names, tool.Name)
	}
	// Taken again so values added while waiting for the upstream are masked.
	guard, err := r.currentGuard(opCtx)
	if err != nil {
		return InventoryOutput{}, errInventory
	}
	// A refusal here (secret in a name or schema, size) retires the binding.
	out, err := presentInventory(guard, s, ordinal, tools)
	if err != nil {
		r.failBinding(s)
		return InventoryOutput{}, errInventory
	}
	s.mu.Lock()
	if s.failed || r.ctx.Err() != nil || opCtx.Err() != nil {
		s.mu.Unlock()
		return InventoryOutput{}, errInventory
	}
	s.tools = tools
	s.upstreamNames = names
	s.inventoryReady = true
	s.mu.Unlock()
	return out, nil
}

// present masks with a snapshot taken after every wait.
func (r *Runtime) present(ctx context.Context, s *slot, ordinal int, tools []InventoryTool) (InventoryOutput, error) {
	guard, err := r.currentGuard(ctx)
	if err != nil {
		return InventoryOutput{}, errInventory
	}
	return presentInventory(guard, s, ordinal, tools)
}

// presentInventory masks a frozen inventory with the given snapshot. Descriptions
// are rewritten; a secret in a tool name or schema refuses the whole inventory.
func presentInventory(guard *outputguard.Snapshot, s *slot, ordinal int, tools []InventoryTool) (InventoryOutput, error) {
	out, err := cloneInventory(ordinal, tools)
	if err != nil {
		return InventoryOutput{}, errInventory
	}
	budget := MaxMaskNodes
	for i := range out.Tools {
		tool := &out.Tools[i]
		if masked, err := guarded(guard, tool.Name); err != nil || masked != tool.Name {
			return InventoryOutput{}, errInventory
		}
		if tool.Description, err = maskString(guard, s.origin+tool.Description, &budget); err != nil {
			return InventoryOutput{}, errInventory
		}
		if tool.Schema, err = maskSchema(guard, tool.Schema); err != nil {
			return InventoryOutput{}, errInventory
		}
	}
	if _, err := marshalBounded(out, MaxInventoryBytes); err != nil {
		return InventoryOutput{}, errInventory
	}
	return out, nil
}

func cloneInventory(ordinal int, tools []InventoryTool) (InventoryOutput, error) {
	copyTools := make([]InventoryTool, len(tools))
	for i, tool := range tools {
		schema, err := cloneValue(tool.Schema, 0)
		if err != nil {
			return InventoryOutput{}, errInventory
		}
		copyTools[i] = InventoryTool{Name: tool.Name, Description: tool.Description, Schema: schema.(map[string]any)}
	}
	return InventoryOutput{Ordinal: ordinal, Tools: copyTools}, nil
}

func (r *Runtime) call(ctx context.Context, input CallInput) (CallOutput, error) {
	opCtx, stop := context.WithTimeout(ctx, opBudget)
	defer stop()
	if r.ctx.Err() != nil {
		return CallOutput{}, errShutdown
	}
	s, ok := r.slotAt(input.Ordinal)
	if !ok {
		return CallOutput{}, errUnavailable
	}
	s.mu.Lock()
	if s.failed || !s.inventoryReady {
		s.mu.Unlock()
		return CallOutput{}, errInventory
	}
	session := s.session
	tools := s.tools
	names := s.upstreamNames
	s.mu.Unlock()
	if session == nil {
		return CallOutput{}, errInventory
	}
	index := -1
	for i, tool := range tools {
		if tool.Name == input.Tool {
			index = i
			break
		}
	}
	if index < 0 {
		return CallOutput{}, errUnknownTool
	}
	if input.Arguments != "" && len(input.Arguments) > MaxArgumentsBytes {
		return CallOutput{}, errArguments
	}
	var args any = map[string]any{}
	if input.Arguments != "" {
		decoded, err := decodeJSONNoDuplicates([]byte(input.Arguments), MaxArgumentsBytes, 32, MaxMaskNodes)
		if err != nil {
			return CallOutput{}, errArguments
		}
		if _, ok := decoded.(map[string]any); !ok {
			return CallOutput{}, errArguments
		}
		args = decoded
	}
	fill, err := r.filler(opCtx, s)
	if err != nil {
		return CallOutput{}, errCallFailed
	}
	defer fill.Close()
	args = fill.JSON(args)
	inserted, err := fill.Guard()
	if err != nil {
		return CallOutput{}, errCallFailed
	}
	argBytes, err := json.Marshal(args)
	if err != nil || len(argBytes) > MaxUpstreamArguments {
		return CallOutput{}, errArguments
	}
	body, err := json.Marshal(struct {
		JSONRPC string             `json:"jsonrpc"`
		ID      int                `json:"id"`
		Method  string             `json:"method"`
		Params  mcp.CallToolParams `json:"params"`
	}{"2.0", 1, "tools/call", mcp.CallToolParams{Name: names[index], Arguments: args}})
	if err != nil || len(body) > 64<<10 {
		return CallOutput{}, errArguments
	}
	if !r.acquireIO(opCtx, s) {
		return CallOutput{}, errCallFailed
	}
	defer releaseIO(s)
	if opCtx.Err() != nil || r.ctx.Err() != nil {
		return CallOutput{}, errCallFailed
	}
	// Refuse before any upstream effect when no current snapshot exists.
	if _, err := r.currentGuard(opCtx); err != nil {
		return CallOutput{}, errCallFailed
	}
	result, err := session.CallTool(opCtx, &mcp.CallToolParams{Name: names[index], Arguments: args})
	if err != nil {
		if _, signed := s.handle.(interface{ Signed() }); signed && s.ctx.Err() == nil {
			return signedFailure(err)
		}
		r.failBinding(s)
		return CallOutput{}, errCallFailed
	}
	// Taken again so values added during the call are masked too.
	guard, err := r.currentGuard(opCtx)
	if err == nil {
		guard, err = outputguard.Union(guard, inserted)
	}
	if err != nil {
		return CallOutput{}, errCallFailed
	}
	masked, err := maskResult(guard, result)
	if err != nil {
		return CallOutput{}, errResultSize
	}
	if opCtx.Err() != nil || r.ctx.Err() != nil {
		return CallOutput{}, errCallFailed
	}
	return CallOutput{Result: string(masked)}, nil
}

// signedFailure answers a failed call of a signed server and keeps the binding:
// every signed call stands alone, so the next one may succeed. The text is ours,
// the transport passes none from the network.
func signedFailure(err error) (CallOutput, error) {
	text := "no answer arrived in time: the call may have taken effect, so check the state before you repeat it"
	var refused *jsonrpc.Error
	if errors.As(err, &refused) {
		text = refused.Message
	}
	result, err := json.Marshal(map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": text}}})
	if err != nil {
		return CallOutput{}, errCallFailed
	}
	return CallOutput{Result: string(result)}, nil
}

func validBinding(b mcpdirectory.Binding) bool {
	return b.ServerID != "" && b.AccountID != "" && len(b.ServerID) <= 256 && len(b.AccountID) <= 256 && b.ServerRevision != 0 && b.AccountRevision != 0
}

// newSlot belongs to the runtime's lifetime ctx.
func newSlot(ctx context.Context, handle UpstreamHandle, b mcpdirectory.Binding, origin Origin) *slot {
	slotCtx, cancel := context.WithCancel(ctx)
	return &slot{namespace: bindingNamespace(b), binding: b, handle: handle, ctx: slotCtx, cancel: cancel, ioGate: make(chan struct{}, 1), initDone: make(chan struct{}), closeDone: make(chan struct{}), closeStarted: make(chan struct{}), origin: originPrefix(origin)}
}

// Attach adds a binding the owner chose while the session runs and returns its
// ordinal. guard masks every later answer; closeLaunch runs when the runtime
// closes. An ordinal is not used twice.
func (r *Runtime) Attach(handle UpstreamHandle, binding mcpdirectory.Binding, origin Origin, guard *outputguard.Snapshot, closeLaunch func(context.Context) error) (int, error) {
	if handle == nil || guard == nil || closeLaunch == nil || !validBinding(binding) {
		return 0, ErrBridge
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.ctx.Err() != nil || len(r.slots) >= mcpdirectory.MaxSelections {
		return 0, ErrBridge
	}
	for _, s := range r.slots {
		if !s.detached && (s.binding.AccountID == binding.AccountID || bindingNamespace(s.binding) == bindingNamespace(binding)) {
			return 0, ErrBridge
		}
	}
	union, err := outputguard.Union(r.guard, guard)
	if err != nil {
		return 0, ErrBridge
	}
	r.guard = union
	added := newSlot(r.ctx, handle, binding, origin)
	added.namespace = freeNamespace(r.slots, binding, origin)
	r.slots = append(r.slots, added)
	r.closers = append(r.closers, closeLaunch)
	return len(r.slots) - 1, nil
}

func (s *slot) markUnreached() {
	s.mu.Lock()
	s.unreached = true
	s.mu.Unlock()
}

// Unreached reports a binding whose server did not answer for its tools; it
// gives none until it is attached again.
func (r *Runtime) Unreached(ordinal int) bool {
	s, ok := r.slotAt(ordinal)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unreached
}

// Detach closes a binding for the rest of the session.
func (r *Runtime) Detach(ctx context.Context, ordinal int) error {
	s, ok := r.slotAt(ordinal)
	if !ok {
		return ErrBridge
	}
	r.mu.Lock()
	s.detached = true
	r.mu.Unlock()
	return r.CloseBinding(ctx, ordinal)
}

// AddOutput masks more values in every later answer.
func (r *Runtime) AddOutput(guard *outputguard.Snapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	union, err := outputguard.Union(r.guard, guard)
	if err != nil || r.closing {
		return ErrBridge
	}
	r.guard = union
	return nil
}
