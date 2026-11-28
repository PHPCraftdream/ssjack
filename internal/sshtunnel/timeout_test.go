package sshtunnel

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMaxOpensBoundWaitsContextually(t *testing.T) {
	f := newFixture(t, true, false, false)
	f.stallBeforeAccept = true
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	firstCtx, firstCancel := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() { _, e := tunnel.Dial(firstCtx, "tcp", "127.0.0.1:8080"); firstDone <- e }()
	select {
	case <-f.pending:
	case <-time.After(time.Second):
		t.Fatal("first pre-accept channel was not pending")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = tunnel.Dial(ctx, "tcp", "127.0.0.1:8080")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bounded call error=%v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("bound wait ignored context")
	}
	if n := len(f.opens); n != 1 {
		t.Fatalf("second channel opened while first pending: %d", n)
	}
	firstCancel()
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first open did not cancel")
	}
	select {
	case <-tunnel.done:
	case <-time.After(time.Second):
		t.Fatal("cancellation failed to invalidate tunnel")
	}
}

func TestOpenTimeoutReclaimsLateAcceptedChannel(t *testing.T) {
	f := newFixture(t, true, false, false)
	f.stallBeforeAccept = true
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080")
	if !errors.Is(err, errOpen) {
		t.Fatalf("timeout error=%v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("open timeout not bounded: %v", elapsed)
	}
	select {
	case <-f.pending:
	case <-time.After(time.Second):
		t.Fatal("fixture did not hold pre-accept request")
	}
	select {
	case <-tunnel.done:
	case <-time.After(time.Second):
		t.Fatal("timeout did not invalidate tunnel")
	}
	// A conforming SSH server cannot accept a request after the connection was torn down;
	// exercise that late fixture branch explicitly and require its Accept to fail/close.
	f.releaseAccept()
	select {
	case acceptErr := <-f.lateAccept:
		if acceptErr == nil {
			select {
			case <-f.closed:
			case <-time.After(time.Second):
				t.Fatal("delayed accepted channel was not closed")
			}
		} else if len(f.active) != 0 {
			t.Fatal("rejected delayed Accept left a fixture channel")
		}
	case <-time.After(time.Second):
		t.Fatal("late Accept cleanup did not complete")
	}
	activeDeadline := time.After(time.Second)
	for len(f.active) != 0 {
		select {
		case <-activeDeadline:
			t.Fatal("late accepted channel remained active after client invalidation")
		case <-time.After(time.Millisecond):
		}
	}
	closed := make(chan struct{})
	go func() { _ = tunnel.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close failed to join timeout worker")
	}
	if n := len(f.active); n != 0 {
		t.Fatalf("fixture still tracks %d active channels", n)
	}
}
