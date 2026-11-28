package sshtunnel

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLateSuccessfulOpenClosesAcceptedChannel(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		name := "unbuffered"
		if buffered {
			name = "buffered"
		}
		t.Run(name, func(t *testing.T) {
			var result chan openResult
			if buffered {
				result = make(chan openResult, 1)
				result <- openResult{} // Keep the result send blocked so abandonment wins.
			} else {
				result = make(chan openResult)
			}
			abandoned := make(chan struct{})
			close(abandoned)
			channel := &fakeSSHChannel{}
			done := make(chan struct{})
			go func() {
				defer close(done)
				publishOpenResult(result, abandoned, openResult{ch: channel})
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("late open result was not handled")
			}
			channel.mu.Lock()
			closed := channel.closed
			channel.mu.Unlock()
			if !closed {
				t.Fatal("late accepted channel was not closed")
			}
		})
	}
}

func TestLateOpenErrorResultCanBeAbandoned(t *testing.T) {
	result := make(chan openResult)
	abandoned := make(chan struct{})
	close(abandoned)
	done := make(chan struct{})
	go func() {
		defer close(done)
		publishOpenResult(result, abandoned, openResult{err: errors.New("open failed")})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("late error result was not handled")
	}
}

type fakeSSHChannel struct {
	mu     sync.Mutex
	closed bool
}

func (*fakeSSHChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (*fakeSSHChannel) Write(p []byte) (int, error) { return len(p), nil }
func (c *fakeSSHChannel) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (*fakeSSHChannel) CloseWrite() error                              { return nil }
func (*fakeSSHChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (*fakeSSHChannel) Stderr() io.ReadWriter                          { return fakeSSHReadWriter{} }

type fakeSSHReadWriter struct{}

func (fakeSSHReadWriter) Read([]byte) (int, error)    { return 0, io.EOF }
func (fakeSSHReadWriter) Write(p []byte) (int, error) { return len(p), nil }

var _ ssh.Channel = (*fakeSSHChannel)(nil)

func TestConfigRequiresExplicitPinsAndBounds(t *testing.T) {
	if _, err := Open(context.Background(), Config{}); !errors.Is(err, errConfig) {
		t.Fatal("empty config was not rejected")
	}
	if validateTarget("example.test:80") == nil || validateTarget("127.0.0.1:0") == nil || validateTarget("127.0.0.1:80") != nil {
		t.Fatal("target validation did not enforce literal loopback and port")
	}
}

func TestDialRejectsUnconfiguredRouteBeforeOpen(t *testing.T) {
	tunnel := &Tunnel{target: "127.0.0.1:8080", sem: make(chan struct{}, 1), done: make(chan struct{})}
	if _, err := tunnel.Dial(context.Background(), "udp", tunnel.target); !errors.Is(err, errConfig) {
		t.Fatal("non-tcp network accepted")
	}
	if _, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8081"); !errors.Is(err, errConfig) {
		t.Fatal("alternate target accepted")
	}
}

func TestChannelConnDoesNotClaimDeadlineSupport(t *testing.T) {
	fixture := newFixture(t, true, false, false)
	defer fixture.close(t)
	tunnel, err := fixture.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	conn, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now()); err == nil {
		t.Fatal("SSH channel unexpectedly accepted a deadline")
	}
}
