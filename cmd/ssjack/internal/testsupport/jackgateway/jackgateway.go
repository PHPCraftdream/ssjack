// Package jackgateway runs an mcp-jack server built from the server SDK behind
// a loopback SSH server, as a remote server that ssjack reaches.
package jackgateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"maps"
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
	// OnePage lists the tools in one answer, as the bridge of a session takes them.
	OnePage   bool
	Down      atomic.Bool // answers nothing but an error, as a server still starting
	Address   string      // of the SSH server
	HostKey   ssh.PublicKey
	Port      int // of the mcp-jack server
	ServerKey ed25519.PublicKey
	State     *jackserver.MemoryState
	// Lose drops the answers of this many further requests after they took effect.
	// Neither counter includes the opening of encrypted sessions.
	Lose     atomic.Int32
	Requests atomic.Int32
	Opened   atomic.Int32           // attempts to open an encrypted session
	Received func(arguments string) // sees what "echo" got

	key     ed25519.PrivateKey
	handler atomic.Pointer[http.Handler]
	mu      sync.Mutex
	wire    bytes.Buffer
}

// Restart replaces the server by one with the given encryption mode; its users
// stay, its encrypted sessions are lost.
func (g *Gateway) Restart(t testing.TB, mode jackserver.Encryption) {
	t.Helper()
	verifier, err := jackserver.NewVerifier(jackserver.Config{Aud: Audience, State: g.State, Nonces: jackserver.NewNonceStore(),
		Native: jackserver.NewNativeTools(jackserver.NativeOptions{}), Audit: jackserver.NewMemoryAuditSink()})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jackserver.NewHandler(jackserver.HandlerConfig{Verifier: verifier, ServerKey: g.key, Profile: jackserver.ProfileBoth, Encryption: mode}, http.HandlerFunc(g.application))
	if err != nil {
		t.Fatal(err)
	}
	g.handler.Store(&signed)
}

// Wire returns the bodies of all requests and answers since the last call.
func (g *Gateway) Wire() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.wire.Reset()
	return g.wire.String()
}

// Start runs a server that offers encryption but does not require it.
func Start(t testing.TB) *Gateway {
	t.Helper()
	fatal := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	serverKey, private, err := ed25519.GenerateKey(rand.Reader)
	fatal(err)
	g := &Gateway{ServerKey: serverKey, State: jackserver.NewMemoryState(), key: private}
	g.Restart(t, jackserver.EncryptionOptional)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		answer := httptest.NewRecorder()
		(*g.handler.Load()).ServeHTTP(answer, r)
		g.mu.Lock()
		g.wire.Write(body)
		g.wire.Write(answer.Body.Bytes())
		g.mu.Unlock()
		if bytes.Contains(body, []byte(`"jack.session.open"`)) {
			g.Opened.Add(1)
		} else {
			g.Requests.Add(1)
			if g.Lose.Add(-1) >= 0 {
				panic(http.ErrAbortHandler)
			}
			g.Lose.Add(1)
		}
		maps.Copy(w.Header(), answer.Header())
		w.WriteHeader(answer.Code)
		_, _ = w.Write(answer.Body.Bytes())
	}))
	t.Cleanup(web.Close)
	g.Port = web.Listener.Addr().(*net.TCPAddr).Port
	g.serveSSH(t)
	return g
}

// application is a small MCP server behind the gateway: "echo" returns its
// arguments as JSON text, "fail" reports a tool error, "broken" is no result.
func (g *Gateway) application(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Cursor    string          `json:"cursor"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&request)
	text := func(text string, failed bool) map[string]any {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": failed}
	}
	tool := func(name string) map[string]any {
		return map[string]any{"name": name, "description": "Synthetic " + name, "inputSchema": map[string]any{"type": "object"}}
	}
	reply := map[string]any{"jsonrpc": "2.0", "id": request.ID}
	switch request.Method + " " + request.Params.Name + request.Params.Cursor {
	case "tools/list ":
		if g.OnePage {
			reply["result"] = map[string]any{"tools": []any{tool("echo"), tool("fail")}}
			break
		}
		reply["result"] = map[string]any{"tools": []any{tool("echo")}, "nextCursor": "2"}
	case "tools/list 2":
		reply["result"] = map[string]any{"tools": []any{tool("fail")}}
	case "tools/call echo":
		if g.Received != nil {
			g.Received(string(request.Params.Arguments))
		}
		reply["result"] = text(string(request.Params.Arguments), false)
	case "tools/call fail":
		reply["result"] = text("it {failed}\x1b[2J", true)
	case "tools/call broken":
		reply["result"] = "text"
	default:
		reply["error"] = map[string]any{"code": -32602, "message": "unknown tool\x1b[2J"}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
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
