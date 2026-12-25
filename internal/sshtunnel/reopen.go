package sshtunnel

import (
	"context"
	"net"
	"sync"
)

// Reopening is a tunnel that is opened again after it ended: a network change,
// a computer that slept and a canceled channel request all end a Tunnel. Only
// the way is opened again; a request that was sent is never repeated here.
type Reopening struct {
	open func(context.Context) (*Tunnel, error)
	life context.Context
	stop context.CancelFunc

	mu     sync.Mutex // held while the tunnel is opened
	tunnel *Tunnel
}

// NewReopening opens the first tunnel at once, so wrong settings show early.
func NewReopening(ctx context.Context, open func(context.Context) (*Tunnel, error)) (*Reopening, error) {
	tunnel, err := open(ctx)
	if err != nil {
		return nil, err
	}
	r := &Reopening{open: open, tunnel: tunnel}
	r.life, r.stop = context.WithCancel(context.Background())
	return r, nil
}

func (t *Tunnel) ended() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed // set at once; done follows when the connection is gone
}

// Dial opens one channel. When the tunnel turns out to be dead, it is opened
// again and the channel is tried once more.
func (r *Reopening) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		return nil, errConfig
	}
	for attempt := 0; ; attempt++ {
		tunnel, err := r.current(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := tunnel.Dial(ctx, network, address)
		if err == nil || attempt == 1 || ctx.Err() != nil || !tunnel.ended() {
			return conn, err
		}
	}
}

func (r *Reopening) current(ctx context.Context) (*Tunnel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.life.Err() != nil {
		return nil, errUnavailable
	}
	if !r.tunnel.ended() {
		return r.tunnel, nil
	}
	opening, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.life, cancel)()
	tunnel, err := r.open(opening)
	if err != nil {
		return nil, errUnavailable
	}
	r.tunnel = tunnel
	return tunnel, nil
}

// Close ends the tunnel for good.
func (r *Reopening) Close() error {
	r.stop()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunnel.Close()
}
