package remotelink

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
)

type stubbornHandler struct{ closed chan struct{} }

func (stubbornHandler) Describe(context.Context) ([]byte, error) { return []byte("{}"), nil }
func (stubbornHandler) Call(context.Context, string, []byte) ([]byte, error) {
	return []byte("{}"), nil
}
func (h stubbornHandler) Close(ctx context.Context) error {
	close(h.closed)
	return errors.New("synthetic close failure")
}

func TestCloseEndsWithItsContextWhileARetryRuns(t *testing.T) {
	live := NewConnections(context.Background(), "", &ownerdb.Manager{}, nil, nil)
	live.stopRetry, live.retried = func() {}, make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := live.Close(ctx); !errors.Is(err, mcpchannel.ErrCleanup) {
		t.Fatalf("close: %v", err)
	}
}

func TestCloseReachesEveryChannel(t *testing.T) {
	live := NewConnections(context.Background(), "", &ownerdb.Manager{}, nil, nil)
	closed := make([]chan struct{}, 3)
	for i := range closed {
		closed[i] = make(chan struct{})
		set, err := mcpchannel.OpenAt(context.Background(), i, 1, time.Minute, func(int) mcpchannel.Handler { return stubbornHandler{closed[i]} })
		if err != nil {
			t.Fatal(err)
		}
		live.used[string(rune('a'+i))] = &connection{ordinal: i, channel: set}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if live.Close(ctx) == nil {
		t.Fatal("a failed close was hidden")
	}
	for i := range closed {
		select {
		case <-closed[i]:
		default:
			t.Fatalf("channel %d was left open", i)
		}
	}
}
