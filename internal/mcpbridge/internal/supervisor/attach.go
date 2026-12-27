package mcpbridge

import (
	"context"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

func validBinding(b mcpdirectory.Binding) bool {
	return b.ServerID != "" && b.AccountID != "" && len(b.ServerID) <= 256 && len(b.AccountID) <= 256 && b.ServerRevision != 0 && b.AccountRevision != 0
}

// newSlot belongs to the runtime's lifetime ctx.
func newSlot(ctx context.Context, handle UpstreamHandle, b mcpdirectory.Binding, origin Origin) *slot {
	slotCtx, cancel := context.WithCancel(ctx)
	return &slot{binding: b, handle: handle, ctx: slotCtx, cancel: cancel, ioGate: make(chan struct{}, 1), initDone: make(chan struct{}), closeDone: make(chan struct{}), closeStarted: make(chan struct{}), origin: originPrefix(origin)}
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
	r.slots = append(r.slots, newSlot(r.ctx, handle, binding, origin))
	r.closers = append(r.closers, closeLaunch)
	return len(r.slots) - 1, nil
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
