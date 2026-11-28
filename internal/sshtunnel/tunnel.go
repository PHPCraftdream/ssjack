package sshtunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/sshauth"
)

var errConfig = errors.New("invalid SSH tunnel configuration")
var errUnavailable = errors.New("SSH tunnel unavailable")
var errOpen = errors.New("SSH tunnel channel open failed")

// Config supplies one selected SSH credential and explicit, independently verified host-key pins.
// ClientConfig.HostKeyCallback is deliberately ignored; pins are the host-key authority.
type Config struct {
	Address      string
	ClientConfig *ssh.ClientConfig
	HostKeys     []ssh.PublicKey
	Target       string
	MaxOpens     int
	OpenTimeout  time.Duration
	CloseGrace   time.Duration
	dialOverride func(context.Context, string, *ssh.ClientConfig) (net.Conn, error)
}

type Tunnel struct {
	mu              sync.Mutex
	client          *ssh.Client
	closed          bool
	active          map[*channelConn]struct{}
	sem             chan struct{}
	wg              sync.WaitGroup
	done            chan struct{}
	watchDone       chan struct{}
	target          string
	targetHostValue string
	targetPortValue uint32
	timeoutValue    time.Duration
	closeGrace      time.Duration
}

// Open authenticates once and creates a tunnel restricted to one literal loopback target.
func Open(ctx context.Context, cfg Config) (*Tunnel, error) {
	if ctx == nil || validateAddress(cfg.Address) != nil || cfg.ClientConfig == nil || cfg.ClientConfig.User == "" || len(cfg.ClientConfig.Auth) != 1 || len(cfg.HostKeys) == 0 || len(cfg.HostKeys) > 8 || validateTarget(cfg.Target) != nil || cfg.MaxOpens < 1 || cfg.MaxOpens > 64 || cfg.OpenTimeout <= 0 || cfg.OpenTimeout > time.Minute || cfg.CloseGrace > time.Minute {
		return nil, errConfig
	}
	pins := make([][]byte, 0, len(cfg.HostKeys))
	seen := map[string]bool{}
	for _, key := range cfg.HostKeys {
		if key == nil {
			return nil, errConfig
		}
		if _, cert := key.(*ssh.Certificate); cert {
			return nil, errConfig
		}
		b := append([]byte(nil), key.Marshal()...)
		if len(b) == 0 || seen[string(b)] {
			return nil, errConfig
		}
		seen[string(b)] = true
		pins = append(pins, b)
	}
	prepared, used, err := sshauth.ForConnection(cfg.ClientConfig)
	if err != nil {
		return nil, errConfig
	}
	prepared.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		for _, pin := range pins {
			if bytes.Equal(pin, key.Marshal()) {
				return nil
			}
		}
		return errors.New("host key rejected")
	}
	var conn net.Conn
	if cfg.dialOverride != nil {
		conn, err = cfg.dialOverride(ctx, cfg.Address, cfg.ClientConfig)
	} else {
		conn, err = sshauth.DialContext(ctx, cfg.Address, cfg.ClientConfig)
	}
	if err != nil {
		return nil, errUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, cfg.Address, prepared)
	if err != nil || !used() || ctx.Err() != nil {
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errUnavailable
	}
	_ = conn.SetDeadline(time.Time{})
	stop()
	grace := cfg.CloseGrace
	if grace <= 0 {
		grace = 3 * time.Second
	}
	t := &Tunnel{client: ssh.NewClient(sshConn, chans, reqs), active: make(map[*channelConn]struct{}), sem: make(chan struct{}, cfg.MaxOpens), done: make(chan struct{}), watchDone: make(chan struct{}), target: cfg.Target, timeoutValue: cfg.OpenTimeout, closeGrace: grace}
	host, portText, _ := net.SplitHostPort(cfg.Target)
	t.targetHostValue = host
	p, _ := strconv.Atoi(portText)
	t.targetPortValue = uint32(p)
	t.mu.Lock()
	t.wg.Add(1)
	t.mu.Unlock()
	go t.watch()
	return t, nil
}

func validateAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	p, e := strconv.Atoi(port)
	if err != nil || host == "" || len(address) > 1024 || strings.ContainsAny(address, "\r\n\x00") || e != nil || p < 1 || p > 65535 {
		return errConfig
	}
	return nil
}
func validateTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	ip := net.ParseIP(host)
	p, e := strconv.Atoi(port)
	if err != nil || ip == nil || !ip.IsLoopback() || e != nil || p < 1 || p > 65535 || strings.Trim(port, "0123456789") != "" {
		return errConfig
	}
	return nil
}

func (t *Tunnel) watch() {
	defer t.wg.Done()
	defer close(t.watchDone)
	_ = t.client.Wait()
	t.mu.Lock()
	t.closed = true
	active := make([]*channelConn, 0, len(t.active))
	for c := range t.active {
		active = append(active, c)
	}
	t.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	close(t.done)
}

// Dial opens exactly one direct-tcpip channel. Calls exceeding MaxOpens wait contextually;
// slots remain occupied until each underlying SSH open completes, including cancellation cleanup.
func (t *Tunnel) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil || network != "tcp" || address == "" {
		return nil, errConfig
	}
	if address != t.target {
		return nil, errConfig
	}
	select {
	case <-t.done:
		return nil, errUnavailable
	default:
	}
	select {
	case t.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, errUnavailable
	}
	defer func() { <-t.sem }()
	t.mu.Lock()
	closed := t.closed
	client := t.client
	t.mu.Unlock()
	if closed {
		return nil, errUnavailable
	}
	// Compare before any channel request; no caller-controlled routing is exposed.
	// Target equality is retained by the tunnel via its immutable channel policy.
	if address != t.target {
		return nil, errConfig
	}
	return t.open(ctx, client)
}

func (t *Tunnel) open(ctx context.Context, client *ssh.Client) (net.Conn, error) {
	result := make(chan openResult)
	abandoned := make(chan struct{})
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errUnavailable
	}
	t.wg.Add(1)
	t.mu.Unlock()
	go func() {
		defer t.wg.Done()
		ch, requests, err := client.OpenChannel("direct-tcpip", ssh.Marshal(directRequest{Host: t.targetHost(), Port: t.targetPort(), OriginHost: "127.0.0.1", OriginPort: 0}))
		r := openResult{ch: ch, requests: requests, err: err}
		publishOpenResult(result, abandoned, r)
	}()
	timer := time.NewTimer(t.openTimeout())
	defer timer.Stop()
	abandon := func() { close(abandoned); _ = t.invalidate() }
	select {
	case r := <-result:
		if r.err != nil {
			return nil, errOpen
		}
		c := &channelConn{Channel: r.ch, owner: t, closeSignal: make(chan struct{})}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			_ = c.Close()
			return nil, errUnavailable
		}
		t.active[c] = struct{}{}
		t.wg.Add(2)
		go c.closeGraceWatcher()
		go func(requests <-chan *ssh.Request) {
			defer t.wg.Done()
			for request := range requests {
				if request.WantReply {
					_ = request.Reply(false, nil)
				}
			}
		}(r.requests)
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		c.setContextDone(stop)
		t.mu.Unlock()
		return c, nil
	case <-ctx.Done():
		abandon()
		return nil, ctx.Err()
	case <-timer.C:
		abandon()
		return nil, errOpen
	case <-t.done:
		close(abandoned)
		return nil, errUnavailable
	}
}

type openResult struct {
	ch       ssh.Channel
	requests <-chan *ssh.Request
	err      error
}

func publishOpenResult(result chan<- openResult, abandoned <-chan struct{}, r openResult) {
	select {
	case result <- r:
	case <-abandoned:
		if r.ch != nil {
			_ = r.ch.Close()
		}
	}
}

type directRequest struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

type channelConn struct {
	ssh.Channel
	owner       *Tunnel
	once        sync.Once
	contextMu   sync.Mutex
	contextDone func() bool
	closed      bool
	ioCount     int
	closeSignal chan struct{}
}

func (c *channelConn) setContextDone(stop func() bool) {
	c.contextMu.Lock()
	if c.closed {
		c.contextMu.Unlock()
		stop()
		return
	}
	c.contextDone = stop
	c.contextMu.Unlock()
}

func (c *channelConn) Read(p []byte) (int, error) {
	if err := c.beginIO(); err != nil {
		return 0, err
	}
	defer c.endIO()
	return c.Channel.Read(p)
}
func (c *channelConn) Write(p []byte) (int, error) {
	if err := c.beginIO(); err != nil {
		return 0, err
	}
	defer c.endIO()
	return c.Channel.Write(p)
}
func (c *channelConn) beginIO() error {
	c.contextMu.Lock()
	defer c.contextMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.ioCount++
	return nil
}
func (c *channelConn) endIO() {
	c.contextMu.Lock()
	c.ioCount--
	c.contextMu.Unlock()
}
func (c *channelConn) closeGraceWatcher() {
	defer c.owner.wg.Done()
	<-c.closeSignal
	c.contextMu.Lock()
	blocked := c.ioCount > 0
	c.contextMu.Unlock()
	if !blocked {
		return
	}
	// A blocked channel operation gets a short grace period; then the SSH transport is invalidated.
	timer := time.NewTimer(c.owner.closeGrace)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-c.owner.done:
		return
	}
	c.contextMu.Lock()
	blocked = c.ioCount > 0
	c.contextMu.Unlock()
	if blocked {
		_ = c.owner.invalidate()
	}
}

func (c *channelConn) Close() error {
	var err error
	c.once.Do(func() {
		c.contextMu.Lock()
		c.closed = true
		close(c.closeSignal)
		stop := c.contextDone
		c.contextDone = nil
		c.contextMu.Unlock()
		if stop != nil {
			stop()
		}
		err = c.Channel.Close()
		c.owner.mu.Lock()
		delete(c.owner.active, c)
		c.owner.mu.Unlock()
	})
	return err
}
func (c *channelConn) LocalAddr() net.Addr  { return tunnelAddr("ssh-channel") }
func (c *channelConn) RemoteAddr() net.Addr { return tunnelAddr("direct-tcpip") }
func (c *channelConn) SetDeadline(time.Time) error {
	return errors.New("SSH channel deadlines are unsupported")
}
func (c *channelConn) SetReadDeadline(time.Time) error {
	return errors.New("SSH channel deadlines are unsupported")
}
func (c *channelConn) SetWriteDeadline(time.Time) error {
	return errors.New("SSH channel deadlines are unsupported")
}

type tunnelAddr string

func (a tunnelAddr) Network() string { return "ssh" }
func (a tunnelAddr) String() string  { return string(a) }

func (t *Tunnel) targetHost() string         { return t.targetHostValue }
func (t *Tunnel) targetPort() uint32         { return t.targetPortValue }
func (t *Tunnel) openTimeout() time.Duration { return t.timeoutValue }
func (t *Tunnel) invalidate() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	client := t.client
	t.mu.Unlock()
	return client.Close()
}

// Close invalidates all channels and waits for every in-flight channel-open worker.
func (t *Tunnel) Close() error {
	_ = t.invalidate()
	<-t.done
	<-t.watchDone
	t.wg.Wait()
	t.mu.Lock()
	active := make([]*channelConn, 0, len(t.active))
	for c := range t.active {
		active = append(active, c)
	}
	t.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	return nil
}
