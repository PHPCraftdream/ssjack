package remotelink

import (
	"context"
	"maps"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
)

// RetryDelay is the first pause before a connection whose server did not answer
// is tried again; it doubles up to retryMax. A test shortens it.
var RetryDelay = 5 * time.Second

const retryMax = time.Minute

// retry connects again what did not answer, so that a server started after the
// session needs no detach and attach.
func (live *Connections) retry(ctx context.Context) {
	defer close(live.retried)
	delay := RetryDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if live.reconnect(ctx) {
			delay = min(2*delay, max(retryMax, RetryDelay))
		} else {
			delay = RetryDelay
		}
	}
}

// reconnect reports whether a connection still waits for its server.
func (live *Connections) reconnect(ctx context.Context) (waiting bool) {
	live.mu.Lock()
	used := maps.Clone(live.used)
	live.mu.Unlock()
	for accountID, connection := range used {
		if live.bridge.Unreached(connection.ordinal) && !live.replace(ctx, accountID) {
			waiting = true
		}
	}
	return waiting
}

// replace gives an unreached connection a new place once its server answers. An
// ordinal is never used twice, so none is spent on a server that is still away.
func (live *Connections) replace(ctx context.Context, accountID string) bool {
	live.change.Lock()
	defer live.change.Unlock()
	used, open := live.usable(accountID)
	if used == nil || !open || !live.bridge.Unreached(used.ordinal) {
		return true
	}
	if !live.answers(ctx, accountID) {
		return false
	}
	// A failure from here on leaves the entry, and the next round tries again.
	if live.retire(ctx, used) != nil {
		return false
	}
	return live.attach(ctx, accountID) == nil
}

// answers asks the server through a bridge of its own, outside the session.
func (live *Connections) answers(ctx context.Context, accountID string) bool {
	binding, _, launch, err := live.mint(accountID)
	if err != nil {
		return false
	}
	handle, guard, err := capability(launch)
	var probe *mcpbridge.Runtime
	if err == nil {
		probe, err = mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{handle}, guard, launch.Close, []mcpdirectory.Binding{binding})
	}
	if err != nil {
		_ = launch.Close(context.Background())
		return false
	}
	defer func() { _ = probe.Close(context.Background()) }()
	_, err = ChannelHandler{Bridge: probe, Ordinal: 0}.Describe(ctx)
	return err == nil
}
