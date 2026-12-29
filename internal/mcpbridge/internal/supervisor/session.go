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
		r.loseBinding(s)
		return InventoryOutput{}, errInventory
	}
	if listing == nil || listing.NextCursor != "" || len(listing.Tools) == 0 || len(listing.Tools) > MaxInventoryTools {
		r.loseBinding(s)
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
			r.loseBinding(s)
			return InventoryOutput{}, errInventory
		}
		if _, exists := seen[tool.Name]; exists {
			r.loseBinding(s)
			return InventoryOutput{}, errInventory
		}
		seen[tool.Name] = struct{}{}
		schema, decodeErr := normalizeJSON(tool.InputSchema, MaxSchemaBytes)
		if decodeErr != nil {
			r.loseBinding(s)
			return InventoryOutput{}, errInventory
		}
		schemaMap, ok := schema.(map[string]any)
		if !ok || schemaMap["type"] != "object" {
			r.loseBinding(s)
			return InventoryOutput{}, errInventory
		}
		name := namespace + tool.Name
		if len(name) > 64 {
			r.loseBinding(s)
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
		r.loseBinding(s)
		return InventoryOutput{}, errInventory
	}
	s.mu.Lock()
	if s.failed || r.ctx.Err() != nil || opCtx.Err() != nil {
		s.mu.Unlock()
		return InventoryOutput{}, errInventory
	}
	s.tools = tools
	s.upstreamNames = names
	s.inventoryReady, s.unreached = true, false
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
		lost := s.unreached || s.renewed
		s.mu.Unlock()
		if lost {
			return failedCall("the connection to this server is lost and is being opened again; this call was not sent, so try it again in a few seconds")
		}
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
		if s.ctx.Err() != nil {
			r.failBinding(s)
			return CallOutput{}, errCallFailed
		}
		if _, signed := s.handle.(interface{ Signed() }); signed {
			return signedFailure(err)
		}
		// The call is never repeated; only the connection is opened again.
		r.loseBinding(s)
		select {
		case r.lost <- struct{}{}:
		default:
		}
		return failedCall("the call failed or no answer arrived: it may have taken effect, so check the state before you repeat it; the connection is being opened again")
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
	return failedCall(text)
}

func failedCall(text string) (CallOutput, error) {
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
// closes or the binding is detached. An ordinal is not given to another binding.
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
	added.closeLaunch = closeLaunch
	added.namespace = freeNamespace(r.slots, binding, origin)
	r.slots = append(r.slots, added)
	return len(r.slots) - 1, nil
}

// Renew gives a lost binding a new connection in its own place: the ordinal and
// its channel stay, and no other place is taken. It waits until the old
// connection is closed; whether that close reported an error does not matter
// any more. The caller keeps the launch when Renew fails. Refresh then asks the
// server for its tools.
func (r *Runtime) Renew(ctx context.Context, ordinal int, handle UpstreamHandle, binding mcpdirectory.Binding, origin Origin, guard *outputguard.Snapshot, closeLaunch func(context.Context) error) error {
	if ctx == nil || handle == nil || guard == nil || closeLaunch == nil || !validBinding(binding) {
		return ErrBridge
	}
	old, ok := r.slotAt(ordinal)
	if !ok || !r.Unreached(ordinal) {
		return ErrBridge
	}
	r.failBinding(old)
	old.mu.Lock()
	started := old.initStarted
	old.mu.Unlock()
	if started && !waitSignal(ctx, old.closeDone) {
		return ErrBridge
	}
	if r.releaseLaunch(ctx, old) != nil {
		return ErrBridge
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.ctx.Err() != nil || r.slots[ordinal] != old || old.detached {
		return ErrBridge
	}
	others := slices.Delete(slices.Clone(r.slots), ordinal, ordinal+1)
	union, err := outputguard.Union(r.guard, guard)
	if err != nil {
		return ErrBridge
	}
	r.guard = union
	renewed := newSlot(r.ctx, handle, binding, origin)
	renewed.namespace = freeNamespace(others, binding, origin)
	renewed.closeLaunch, renewed.renewed = closeLaunch, true
	r.slots[ordinal] = renewed
	return nil
}

// Refresh asks the server of a renewed binding for its tools. It does not take
// one of the places of the calls.
func (r *Runtime) Refresh(ctx context.Context, ordinal int) error {
	if ctx == nil {
		return ErrBridge
	}
	r.mu.Lock()
	if r.closing || r.ctx.Err() != nil {
		r.mu.Unlock()
		return ErrBridge
	}
	r.enterLocked()
	r.renewing++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.renewing--
		r.mu.Unlock()
		r.release()
	}()
	_, err := r.describe(ctx, ordinal)
	return err
}

// Lost receives when a call has lost its connection.
func (r *Runtime) Lost() <-chan struct{} { return r.lost }

// releaseLaunch closes the launch of a closed binding once.
func (r *Runtime) releaseLaunch(ctx context.Context, s *slot) error {
	r.mu.Lock()
	closeLaunch := s.closeLaunch
	r.mu.Unlock()
	if closeLaunch == nil {
		return nil
	}
	if closeLaunch(ctx) != nil {
		return ErrBridge
	}
	r.mu.Lock()
	s.closeLaunch = nil
	r.mu.Unlock()
	return nil
}

// loseBinding ends a connection that may be opened again.
func (r *Runtime) loseBinding(s *slot) {
	s.markUnreached()
	r.failBinding(s)
}

func (s *slot) markUnreached() {
	s.mu.Lock()
	s.unreached = true
	s.mu.Unlock()
}

// Unreached reports a binding whose server gave no tools or lost a call; it
// answers nothing until it is renewed.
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
	r.mu.Lock()
	if ordinal < 0 || ordinal >= len(r.slots) {
		r.mu.Unlock()
		return ErrBridge
	}
	s := r.slots[ordinal]
	s.detached = true // Renew does not replace it from here on
	r.mu.Unlock()
	if err := r.CloseBinding(ctx, ordinal); err != nil {
		return err
	}
	return r.releaseLaunch(ctx, s)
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
