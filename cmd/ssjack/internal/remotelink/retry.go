package remotelink

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
)

// RetryDelay is the first pause before a connection whose server did not answer
// is tried again; it doubles up to retryMax. A test shortens it.
var RetryDelay = 5 * time.Second

const (
	retryMax      = time.Minute
	retryParallel = 4
	// renewBudget bounds one attempt: closing the old connection and the answer.
	renewBudget = 2 * mcpbridge.OpBudget
	// dropBudget bounds the closing of a capability that was not used.
	dropBudget = 5 * time.Second
)

// retry opens lost connections again, so that a server that starts after the
// session, or restarts, needs no detach and attach.
func (live *Connections) retry(ctx context.Context) {
	defer close(live.retried)
	delay := RetryDelay
	for {
		lost := false
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-live.bridge.Lost():
			timer.Stop()
			lost = true
		case <-timer.C:
		}
		if live.reconnect(ctx) && !lost {
			delay = min(2*delay, max(retryMax, RetryDelay))
		} else {
			delay = RetryDelay
		}
	}
}

// reconnect reports whether a connection still waits for its server. A slow
// server holds up neither the others nor the owner's commands.
func (live *Connections) reconnect(ctx context.Context) (waiting bool) {
	live.mu.Lock()
	used := maps.Clone(live.used)
	live.mu.Unlock()
	var (
		workers sync.WaitGroup
		mu      sync.Mutex
		places  = make(chan struct{}, retryParallel)
	)
	for accountID, connection := range used {
		if !live.bridge.Unreached(connection.ordinal) {
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			places <- struct{}{}
			defer func() { <-places }()
			if !live.renew(ctx, accountID, connection) {
				mu.Lock()
				waiting = true
				mu.Unlock()
			}
		}()
	}
	workers.Wait()
	return waiting
}

// renew opens a lost connection again in its own place. The bridge refuses when
// the owner has detached it meanwhile.
func (live *Connections) renew(ctx context.Context, accountID string, used *connection) bool {
	ctx, cancel := context.WithTimeout(ctx, renewBudget)
	defer cancel()
	if ctx.Err() != nil {
		return false
	}
	binding, origin, launch, err := live.mint(accountID)
	if err != nil {
		return false
	}
	handle, guard, err := capability(launch)
	if err == nil {
		err = live.mask(guard)
	}
	if err == nil {
		err = live.bridge.Renew(ctx, used.ordinal, handle, binding, origin, guard, launch.Close)
	}
	if err != nil {
		drop, stop := context.WithTimeout(context.Background(), dropBudget)
		defer stop()
		_ = launch.Close(drop)
		return false
	}
	if live.bridge.Refresh(ctx, used.ordinal) != nil {
		return false
	}
	live.publish(func() { used.renewed++ })
	return true
}
