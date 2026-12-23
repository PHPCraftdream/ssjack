// Package jackgateway runs an mcp-jack server built from the server SDK behind
// a loopback SSH server, as a remote server that ssjack reaches.
package jackgateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"golang.org/x/crypto/ssh"
)

const (
	Audience = "jackgateway-test"
	Password = "synthetic gateway SSH password"
)

// Gateway is a running server. Its state is empty until Invite or a test adds
// something.
type Gateway struct {
	Address   string // of the SSH server
	HostKey   ssh.PublicKey
	Port      int // of the mcp-jack server
	ServerKey ed25519.PublicKey
	State     *jackserver.MemoryState
	// Lose drops the answers of this many further requests after they took effect.
	Lose     atomic.Int32
	Requests atomic.Int32
}

func Start(t testing.TB) *Gateway {
	t.Helper()
	fatal := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	serverKey, private, err := ed25519.GenerateKey(rand.Reader)
	fatal(err)
	g := &Gateway{ServerKey: serverKey, State: jackserver.NewMemoryState()}
	verifier, err := jackserver.NewVerifier(jackserver.Config{Aud: Audience, State: g.State, Nonces: jackserver.NewNonceStore(),
		Native: jackserver.NewNativeTools(jackserver.NativeOptions{}), Audit: jackserver.NewMemoryAuditSink()})
	fatal(err)
	signed, err := jackserver.NewHandler(jackserver.HandlerConfig{Verifier: verifier, ServerKey: private, Profile: jackserver.ProfileBoth}, http.NotFoundHandler())
	fatal(err)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.Requests.Add(1)
		if g.Lose.Add(-1) >= 0 {
			signed.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		g.Lose.Add(1)
		signed.ServeHTTP(w, r)
	}))
	t.Cleanup(web.Close)
	g.Port = web.Listener.Addr().(*net.TCPAddr).Port
	g.serveSSH(t)
	return g
}

// Invite creates an administrator invite.
func (g *Gateway) Invite(t testing.TB) string {
	t.Helper()
	code, err := jackserver.BootstrapAdmin(g.State, time.Now().Unix(), 600, jackserver.NativeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (g *Gateway) serveSSH(t testing.TB) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if !bytes.Equal(password, []byte(Password)) {
			return nil, errors.New("denied")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.HostKey, g.Address = host.PublicKey(), listener.Addr().String()
	var wait sync.WaitGroup
	wait.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wait.Go(func() { g.serveConn(conn, config) })
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		wait.Wait()
	})
}

func (g *Gateway) serveConn(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for request := range channels {
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if request.ChannelType() != "direct-tcpip" || ssh.Unmarshal(request.ExtraData(), &target) != nil {
			_ = request.Reject(ssh.Prohibited, "only forwarding")
			continue
		}
		upstream, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
		if err != nil {
			_ = request.Reject(ssh.ConnectionFailed, "refused")
			continue
		}
		channel, channelRequests, err := request.Accept()
		if err != nil {
			_ = upstream.Close()
			continue
		}
		go ssh.DiscardRequests(channelRequests)
		go func() {
			_, _ = io.Copy(upstream, channel)
			_ = upstream.Close()
		}()
		go func() {
			_, _ = io.Copy(channel, upstream)
			_ = channel.Close()
		}()
	}
}
