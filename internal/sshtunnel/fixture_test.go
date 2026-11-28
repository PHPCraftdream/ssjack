package sshtunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/sshauth"
	"golang.org/x/crypto/ssh"
)

type memoryConn struct {
	in         <-chan []byte
	out        chan<- []byte
	done       <-chan struct{}
	closeFn    func()
	addr       string
	mu         sync.Mutex
	pending    []byte
	dropWrites atomic.Bool
	shared     *memoryEnd
}
type memoryEnd struct {
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
}

func memoryPair() (net.Conn, net.Conn) {
	a, b := make(chan []byte, 32), make(chan []byte, 32)
	shared := &memoryEnd{done: make(chan struct{})}
	closeBoth := func() { shared.once.Do(func() { close(shared.done) }) }
	return &memoryConn{in: a, out: b, done: shared.done, closeFn: closeBoth, addr: "a", shared: shared}, &memoryConn{in: b, out: a, done: shared.done, closeFn: closeBoth, addr: "b", shared: shared}
}
func (c *memoryConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.pending) == 0 {
		select {
		case b := <-c.in:
			c.pending = b
		case <-c.done:
			return 0, io.EOF
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func (c *memoryConn) Write(p []byte) (int, error) {
	c.shared.mu.Lock()
	defer c.shared.mu.Unlock()
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	if c.dropWrites.Load() {
		return len(p), nil
	}
	select {
	case c.out <- append([]byte(nil), p...):
		return len(p), nil
	default:
		return 0, errors.New("memory connection write buffer full")
	}
}
func (c *memoryConn) Close() error {
	c.shared.mu.Lock()
	defer c.shared.mu.Unlock()
	c.closeFn()
	return nil
}
func (c *memoryConn) LocalAddr() net.Addr              { return tunnelAddr(c.addr) }
func (c *memoryConn) RemoteAddr() net.Addr             { return tunnelAddr(c.addr) }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

type sshFixture struct {
	t                 *testing.T
	host              ssh.Signer
	user              ssh.Signer
	conn              net.Conn
	stop              chan struct{}
	done              chan struct{}
	opens             chan string
	opened            chan struct{}
	closed            chan struct{}
	active            chan struct{}
	authOK            bool
	deny              bool
	stall             bool
	mu                sync.Mutex
	count             int
	gateway           func(io.ReadWriteCloser)
	stallBeforeAccept bool
	pending           chan ssh.NewChannel
	release           chan struct{}
	releaseOnce       sync.Once
	lateAccept        chan error
	serverWG          sync.WaitGroup
	channelWG         sync.WaitGroup
	gatewayWG         sync.WaitGroup
	requestWG         sync.WaitGroup
	noClientAuth      atomic.Bool
	serverConn        net.Conn
}

func newFixture(t *testing.T, authOK, deny, stall bool) *sshFixture {
	return newFixtureWithAuthMode(t, authOK, deny, stall, false)
}
func newFixtureWithAuthMode(t *testing.T, authOK, deny, stall, noClientAuth bool) *sshFixture {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(priv)
	up, uk, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(uk)
	_ = pub
	_ = up
	f := &sshFixture{t: t, host: host, user: user, stop: make(chan struct{}), done: make(chan struct{}), opens: make(chan string, 32), opened: make(chan struct{}, 32), closed: make(chan struct{}, 32), active: make(chan struct{}, 32), authOK: authOK, deny: deny, stall: stall, pending: make(chan ssh.NewChannel, 32), release: make(chan struct{}), lateAccept: make(chan error, 32), noClientAuth: atomic.Bool{}}
	f.noClientAuth.Store(noClientAuth)
	client, server := memoryPair()
	f.conn = client
	f.serverConn = server
	f.serverWG.Add(1)
	go func() { defer f.serverWG.Done(); f.serve(server) }()
	return f
}
func (f *sshFixture) serve(raw net.Conn) {
	defer close(f.done)
	defer raw.Close()
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if f.authOK && bytes.Equal(p, []byte("selected")) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(f.host)
	if f.noClientAuth.Load() {
		cfg.NoClientAuth = true
	}
	_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	f.requestWG.Add(1)
	go func() {
		defer f.requestWG.Done()
		for request := range reqs {
			if request.WantReply {
				_ = request.Reply(false, nil)
			}
		}
	}()
	for incoming := range chans {
		if incoming.ChannelType() != "direct-tcpip" {
			_ = incoming.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		var req directRequest
		if err := ssh.Unmarshal(incoming.ExtraData(), &req); err != nil {
			_ = incoming.Reject(ssh.Prohibited, "bad")
			continue
		}
		f.mu.Lock()
		f.count++
		f.mu.Unlock()
		f.opens <- req.Host + ":" + itoa(req.Port)
		if f.deny {
			_ = incoming.Reject(ssh.Prohibited, "admin prohibited")
			continue
		}
		if f.stallBeforeAccept {
			f.pending <- incoming
			select {
			case <-f.release:
			case <-f.stop:
				_ = incoming.Reject(ssh.Prohibited, "stopped")
				continue
			}
		}
		ch, requests, err := incoming.Accept()
		if err != nil {
			f.lateAccept <- err
			continue
		}
		f.active <- struct{}{}
		f.opened <- struct{}{}
		f.channelWG.Add(1)
		if f.stallBeforeAccept {
			f.lateAccept <- nil
		}
		go func() {
			defer f.channelWG.Done()
			defer func() {
				<-f.active
				f.closed <- struct{}{}
			}()
			f.requestWG.Add(1)
			go func() {
				defer f.requestWG.Done()
				for request := range requests {
					if request.WantReply {
						_ = request.Reply(false, nil)
					}
				}
			}()
			if f.stall {
				<-f.stop
				_ = ch.Close()
				return
			}
			if f.gateway != nil {
				f.gatewayWG.Add(1)
				defer f.gatewayWG.Done()
				f.gateway(ch)
				_ = ch.Close()
				return
			}
			_, _ = io.Copy(ch, ch)
			_ = ch.Close()
		}()
	}
}
func (f *sshFixture) config() *ssh.ClientConfig {
	return &ssh.ClientConfig{User: "operator", Auth: []ssh.AuthMethod{sshauth.Password([]byte("selected"))}, HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
		return errors.New("caller callback must not be authoritative")
	}}
}
func (f *sshFixture) open(t *testing.T, target string, max int, timeout time.Duration) (*Tunnel, error) {
	t.Helper()
	cfg := Config{Address: "memory.invalid:22", ClientConfig: f.config(), HostKeys: []ssh.PublicKey{f.host.PublicKey()}, Target: target, MaxOpens: max, OpenTimeout: timeout, dialOverride: func(context.Context, string, *ssh.ClientConfig) (net.Conn, error) { return f.conn, nil }}
	return Open(context.Background(), cfg)
}
func (f *sshFixture) blackholeServerWrites(enabled bool) {
	f.serverConn.(*memoryConn).dropWrites.Store(enabled)
}
func (f *sshFixture) releaseAccept() {
	f.releaseOnce.Do(func() { close(f.release) })
}
func (f *sshFixture) close(t *testing.T) {
	t.Helper()
	select {
	case <-f.stop:
	default:
		close(f.stop)
	}
	f.releaseAccept()
	_ = f.conn.Close()
	select {
	case <-f.done:
	case <-time.After(time.Second):
		t.Fatal("SSH fixture server did not stop")
	}
	select {
	case <-f.stop:
	default:
		close(f.stop)
	}
	f.serverWG.Wait()
	serverDone := make(chan struct{})
	go func() { f.channelWG.Wait(); f.gatewayWG.Wait(); f.requestWG.Wait(); close(serverDone) }()
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("fixture-owned channel/request/gateway goroutines leaked")
	}
	deadline := time.After(time.Second)
	for {
		select {
		case <-deadline:
			if len(f.active) != 0 {
				t.Fatal("fixture channels leaked")
			}
			return
		case <-time.After(time.Millisecond):
			if len(f.active) == 0 {
				return
			}
		}
	}
}
func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestOpenSelectedAuthPinAndWrongCredentials(t *testing.T) {
	f := newFixture(t, true, false, false)
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 2, time.Second)
	if err != nil {
		t.Fatal("selected auth/pin rejected", err)
	}
	_ = tunnel.Close()
	bad := newFixture(t, false, false, false)
	defer bad.close(t)
	_, err = bad.open(t, "127.0.0.1:8080", 1, time.Second)
	if err == nil {
		t.Fatal("wrong credential accepted")
	}
}
func TestSelectedCredentialsMustBeUsed(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth ssh.AuthMethod
	}{
		{name: "password", auth: sshauth.Password([]byte("selected"))},
		{name: "public-key", auth: sshauth.PublicKey(newFixtureSigner(t))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtureWithAuthMode(t, true, false, false, true)
			defer f.close(t)
			cfg := f.config()
			cfg.Auth = []ssh.AuthMethod{tc.auth}
			_, err := Open(context.Background(), Config{Address: "memory.invalid:22", ClientConfig: cfg, HostKeys: []ssh.PublicKey{f.host.PublicKey()}, Target: "127.0.0.1:8080", MaxOpens: 1, OpenTimeout: time.Second, dialOverride: func(context.Context, string, *ssh.ClientConfig) (net.Conn, error) { return f.conn, nil }})
			if err == nil {
				t.Fatal("tunnel accepted none authentication")
			}
		})
	}
}

func newFixtureSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestBlackholedCloseInvalidatesTunnel(t *testing.T) {
	f := newFixture(t, true, false, true)
	defer f.close(t)
	tunnel, err := Open(context.Background(), Config{Address: "memory.invalid:22", ClientConfig: f.config(), HostKeys: []ssh.PublicKey{f.host.PublicKey()}, Target: "127.0.0.1:8080", MaxOpens: 1, OpenTimeout: time.Second, CloseGrace: 100 * time.Millisecond, dialOverride: func(context.Context, string, *ssh.ClientConfig) (net.Conn, error) { return f.conn, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := tunnel.Dial(ctx, "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	<-f.opened
	f.blackholeServerWrites(true)
	readDone := make(chan error, 1)
	entered := make(chan struct{})
	channel := conn.(*channelConn)
	channel.Channel = &readSignalChannel{Channel: channel.Channel, entered: entered}
	go func() { var b [1]byte; _, e := conn.Read(b[:]); readDone <- e }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("read did not enter underlying channel")
	}
	started := time.Now()
	cancel()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("blocked read succeeded")
		}
		if time.Since(started) > 500*time.Millisecond {
			t.Fatal("blocked read exceeded close grace")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read survived close grace")
	}
	select {
	case <-tunnel.done:
	case <-time.After(time.Second):
		t.Fatal("tunnel was not invalidated")
	}
	tunnel.mu.Lock()
	active := len(tunnel.active)
	tunnel.mu.Unlock()
	if active != 0 {
		t.Fatal("active channels remained")
	}
	if _, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080"); err == nil {
		t.Fatal("invalidated tunnel accepted Dial")
	}
	_ = tunnel.Close()
}

func TestWrongPinRejected(t *testing.T) {
	f := newFixture(t, true, false, false)
	defer f.close(t)
	p, _, _ := ed25519.GenerateKey(rand.Reader)
	wrong, err := ssh.NewPublicKey(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(context.Background(), Config{Address: "memory.invalid:22", ClientConfig: f.config(), HostKeys: []ssh.PublicKey{wrong}, Target: "127.0.0.1:8080", MaxOpens: 1, OpenTimeout: time.Second, dialOverride: func(context.Context, string, *ssh.ClientConfig) (net.Conn, error) { return f.conn, nil }})
	if err == nil {
		t.Fatal("wrong pin accepted")
	}
}
func TestDirectChannelPolicyAndCloseOwnership(t *testing.T) {
	f := newFixture(t, true, false, false)
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ n, a string }{{"udp", "127.0.0.1:8080"}, {"tcp", "127.0.0.1:8081"}} {
		if _, err := tunnel.Dial(context.Background(), tc.n, tc.a); err == nil || bytes.Contains([]byte(err.Error()), []byte(tc.a)) {
			t.Fatalf("invalid dial error=%v", err)
		}
	}
	f.mu.Lock()
	invalidOpens := f.count
	f.mu.Unlock()
	if invalidOpens != 0 {
		t.Fatalf("invalid dials opened %d channels, want zero", invalidOpens)
	}
	conn, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	<-f.opened
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.closed:
	case <-time.After(time.Second):
		t.Fatal("explicit connection Close did not close remote channel")
	}
	second, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	<-f.opened
	_ = tunnel.Close()
	select {
	case <-f.closed:
	case <-time.After(time.Second):
		t.Fatal("Tunnel.Close did not close independently held channel")
	}
	b := make([]byte, 1)
	if _, err := second.Read(b); err == nil {
		t.Fatal("channel remained live after Close")
	}
}
func TestAdminProhibitedDoesNotRetry(t *testing.T) {
	f := newFixture(t, true, true, false)
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if _, err = tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080"); err == nil {
		t.Fatal("admin-prohibited accepted")
	}
	f.mu.Lock()
	n := f.count
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("opens=%d, want one", n)
	}
}
func TestPendingOpenCancellationInvalidatesAndJoins(t *testing.T) {
	// The in-memory server's delayed Accept fails after connection teardown;
	// accepted-channel cleanup after abandonment is covered by the unit test.
	f := newFixture(t, true, false, false)
	f.stallBeforeAccept = true
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := tunnel.Dial(ctx, "tcp", "127.0.0.1:8080"); done <- e }()
	select {
	case <-f.pending:
	case <-time.After(time.Second):
		t.Fatal("no direct channel pending acceptance")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Dial cancellation stalled")
	}
	closed := make(chan struct{})
	go func() { _ = tunnel.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close failed to join open worker")
	}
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
		t.Fatal("fixture did not report delayed Accept outcome")
	}
}

type readSignalChannel struct {
	ssh.Channel
	entered chan struct{}
	once    sync.Once
}

func (c *readSignalChannel) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	return c.Channel.Read(p)
}

func TestPostDialContextCancellationClosesBlockedRead(t *testing.T) {
	f := newFixture(t, true, false, true)
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	ctx, cancel := context.WithCancel(context.Background())
	c, err := tunnel.Dial(ctx, "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	entered := make(chan struct{})
	c.(*channelConn).Channel = &readSignalChannel{Channel: c.(*channelConn).Channel, entered: entered}
	go func() { var b [1]byte; _, e := c.Read(b[:]); read <- e }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("read did not enter Read")
	}
	cancel()
	select {
	case e := <-read:
		if e == nil {
			t.Fatal("read succeeded")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("read was not interrupted")
	}
}
func TestSSHDropClosesReturnedConnection(t *testing.T) {
	f := newFixture(t, true, false, true)
	defer f.close(t)
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tunnel.Dial(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.conn.Close()
	read := make(chan error, 1)
	go func() { var b [1]byte; _, e := c.Read(b[:]); read <- e }()
	select {
	case <-read:
	case <-time.After(time.Second):
		t.Fatal("SSH drop did not close channel")
	}
	_ = tunnel.Close()
}

var _ = context.Canceled
