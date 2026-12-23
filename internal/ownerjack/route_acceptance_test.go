package ownerjack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/sshauth"
	"golang.org/x/crypto/ssh"
)

type routeFixture struct {
	listener               net.Listener
	gatewayListener        net.Listener
	gatewayPort            int
	gatewayHits            atomic.Int32
	gatewayHit             chan struct{}
	gatewayDone            chan struct{}
	host                   ssh.Signer
	server                 ed25519.PrivateKey
	serverPub              ed25519.PublicKey
	mode                   string
	sdk                    http.Handler
	mu                     sync.Mutex
	requests, opens        int
	destination, tool      string
	provedInvite, sentCode bool
	done                   chan struct{}
	closed                 chan struct{}
	tunnelClosed           chan struct{}
	requestReceived        chan struct{}
}

func newRouteFixture(t *testing.T, mode string) *routeFixture {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	f := &routeFixture{listener: ln, gatewayListener: gateway, gatewayPort: gateway.Addr().(*net.TCPAddr).Port, gatewayHit: make(chan struct{}, 1), gatewayDone: make(chan struct{}), host: host, server: priv, serverPub: pub, mode: mode, done: make(chan struct{}), closed: make(chan struct{}), tunnelClosed: make(chan struct{}), requestReceived: make(chan struct{})}
	go f.acceptGatewayHits()
	go f.serve()
	t.Cleanup(func() {
		_ = gateway.Close()
		select {
		case <-f.gatewayDone:
		case <-time.After(time.Second):
			t.Error("gateway trap did not stop")
		}
		_ = ln.Close()
		select {
		case <-f.done:
		case <-time.After(time.Second):
			t.Error("SSH fixture did not stop")
		}
	})
	return f
}
func (f *routeFixture) acceptGatewayHits() {
	defer close(f.gatewayDone)
	for {
		conn, err := f.gatewayListener.Accept()
		if err != nil {
			return
		}
		f.gatewayHits.Add(1)
		select {
		case f.gatewayHit <- struct{}{}:
		default:
		}
		_ = conn.Close()
	}
}
func (f *routeFixture) assertNoGatewayHit(t *testing.T) {
	t.Helper()
	select {
	case <-f.gatewayHit:
		t.Fatal("enrollment connected directly to the loopback gateway")
	case <-time.After(50 * time.Millisecond):
	}
	if hits := f.gatewayHits.Load(); hits != 0 {
		t.Fatalf("direct loopback gateway connections=%d; want 0", hits)
	}
}

func (f *routeFixture) serve() {
	defer close(f.done)
	defer close(f.tunnelClosed)
	conn, err := f.listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) == "pass" {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}}
	cfg.AddHostKey(f.host)
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "direct-tcpip" {
			_ = ch.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		f.mu.Lock()
		f.opens++
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if ssh.Unmarshal(ch.ExtraData(), &target) == nil {
			f.destination = net.JoinHostPort(target.Host, strconv.FormatUint(uint64(target.Port), 10))
		}
		f.mu.Unlock()
		go ssh.DiscardRequests(requests)
		go f.handle(channel)
	}
}

// useSDK replaces the scripted gateway with a real handler.
func (f *routeFixture) useSDK(handler http.Handler) {
	f.mu.Lock()
	f.sdk = handler
	f.mu.Unlock()
}
func (f *routeFixture) handle(ch ssh.Channel) {
	defer ch.Close()
	defer func() { close(f.closed) }()
	f.mu.Lock()
	sdk := f.sdk
	f.mu.Unlock()
	if sdk != nil {
		serveOnce(sdk, ch)
		return
	}
	br := bufio.NewReader(ch)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	body, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()
	if f.mode == "hang" {
		return
	}
	if f.mode == "cancel-after-dispatch" {
		close(f.requestReceived)
		select {
		case <-f.done:
		case <-time.After(time.Second):
		}
		return
	}
	if f.mode == "drop" {
		return
	}
	if f.mode == "unsigned" {
		_, _ = io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
		return
	}
	auth, err := jack.ParseRequestAuth(req.Header.Values("Jack-Auth"))
	if err != nil {
		return
	}
	var decoded map[string]any
	if err := jsonUnmarshal(body, &decoded); err != nil {
		return
	}
	params, _ := decoded["params"].(map[string]any)
	args, _ := params["arguments"].(map[string]any)
	pubText, _ := args["public_key"].(string)
	toolName, _ := params["name"].(string)
	inviteKey, _ := args["invite_key"].(string)
	inviteProof, _ := args["invite_proof"].(string)
	enrolledName, _ := args["name"].(string)
	wantKey, wantProof, _ := jack.EnrollProof(routeInvite, "ownerjack-test", auth.Kid, enrolledName, auth.TS)
	f.mu.Lock()
	f.tool = toolName
	f.provedInvite = inviteKey == wantKey && inviteProof == wantProof
	f.sentCode = bytes.Contains(body, []byte(routeInvite))
	f.mu.Unlock()
	newPub, err := base64.RawURLEncoding.DecodeString(pubText)
	if err != nil {
		return
	}
	keyID := jack.KeyID(newPub)
	valid := ed25519.Verify(newPub, []byte(jack.RequestSigningString(req.Method, req.URL.RequestURI(), "ownerjack-test", auth.Kid, auth.TS, auth.Nonce, body)), mustDecodeAuth(auth.Sig))
	if !valid || auth.Kid != keyID {
		f.mode = "unsigned"
		_, _ = io.WriteString(ch, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
		return
	}
	name, _ := args["name"].(string)
	if f.mode == "mismatch-kid" {
		keyID = "wrong"
	}
	if f.mode == "mismatch-name" {
		name = "wrong"
	}
	result, _ := jsonMarshal(map[string]any{"jsonrpc": "2.0", "id": decoded["id"], "result": map[string]any{"content": []any{}, "isError": false, "structuredContent": map[string]any{"kid": keyID, "name": name, "admin": true}}})
	responseTS := time.Now().Unix()
	sig := ed25519.Sign(f.server, []byte(jack.ResponseSigningString(http.StatusOK, auth.Sig, jack.KeyID(f.serverPub), responseTS, result)))
	if f.mode == "bad-response" {
		sig[0] ^= 1
	}
	header := jack.FormatResponseAuth(jack.ResponseAuth{Kid: jack.KeyID(f.serverPub), TS: responseTS, Sig: jack.EncodeBase64URL(sig)})
	_, _ = fmt.Fprintf(ch, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nJack-Auth: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", header, len(result))
	_, _ = ch.Write(result)
}
func mustDecodeAuth(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }

// Keep serialization calls local to this test fixture to avoid coupling fixture behavior to servers.
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }

type routeProvider struct {
	f           *routeFixture
	pin         ssh.PublicKey
	address     string
	gatewayPort int
	unreachable bool
}

func (p routeProvider) AgentSSH(context.Context, string, string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	address := p.address
	if p.unreachable {
		address = "127.0.0.1:1"
	}
	return &ssh.ClientConfig{User: "test", Auth: []ssh.AuthMethod{sshauth.Password([]byte("pass"))}}, address, []ssh.PublicKey{p.pin}, nil
}

var routeInvite = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))

func runRoute(t *testing.T, f *routeFixture, provider routeProvider, ctx context.Context, suppliedPin []byte) (Result, error, []byte, []byte, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	invite := []byte(routeInvite)
	serverKey := append([]byte(nil), suppliedPin...)
	result, err := Enroll(ctx, provider, EnrollmentConfig{GatewayPort: provider.gatewayPort, Audience: "ownerjack-test", Name: "alice", Invite: invite, Seed: seed, ServerKey: serverKey, SSHServerID: "server", SSHAccount: "account", Timeout: 5 * time.Second})
	return result, err, append([]byte(nil), seed...), append([]byte(nil), invite...), append([]byte(nil), serverKey...)
}
func TestEnrollmentInProcessSSHRoute(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		wantErr    error
	}{{"success", "ok", nil}, {"unsigned", "unsigned", ErrUncertain}, {"bad response signature", "bad-response", ErrUncertain}, {"kid mismatch", "mismatch-kid", ErrUncertain}, {"name mismatch", "mismatch-name", ErrUncertain}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRouteFixture(t, tc.mode)
			provider := routeProvider{f: f, pin: f.host.PublicKey(), address: f.listener.Addr().String(), gatewayPort: f.gatewayPort}
			result, err, seed, invite, serverKey := runRoute(t, f, provider, context.Background(), f.serverPub)
			if tc.wantErr == nil {
				f.mu.Lock()
				destination, tool, proved, sentCode := f.destination, f.tool, f.provedInvite, f.sentCode
				f.mu.Unlock()
				if destination != net.JoinHostPort("127.0.0.1", strconv.Itoa(f.gatewayPort)) || tool != "jack.enroll" || !proved || sentCode || !result.Admin {
					t.Fatal("enrollment did not reach the fixed target with a proof of the invite, without its code, and the admin flag")
				}
				if err != nil || result.KID == "" || result.Name != "alice" {
					t.Fatalf("result=%+v err=%v", result, err)
				}
				if !bytes.Equal(seed, make([]byte, len(seed))) || !bytes.Equal(invite, make([]byte, len(invite))) || !bytes.Equal(serverKey, make([]byte, len(serverKey))) {
					t.Fatal("enrollment inputs were not cleared")
				}
			} else if err != tc.wantErr {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
			f.assertNoGatewayHit(t)
			select {
			case <-f.tunnelClosed:
			case <-time.After(time.Second):
				t.Fatal("SSH transport did not close after enrollment")
			}
			f.mu.Lock()
			requests, opens := f.requests, f.opens
			f.mu.Unlock()
			if requests != 1 || opens != 1 {
				t.Fatalf("requests=%d SSH channels=%d; want one each", requests, opens)
			}
			select {
			case <-f.closed:
			case <-time.After(time.Second):
				t.Fatal("SSH tunnel closure did not close the forwarded channel")
			}
		})
	}
}
func TestEnrollmentCancellationAfterDispatchIsUncertain(t *testing.T) {
	f := newRouteFixture(t, "cancel-after-dispatch")
	provider := routeProvider{pin: f.host.PublicKey(), address: f.listener.Addr().String(), gatewayPort: f.gatewayPort}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		err                  error
		seed, invite, server []byte
	}
	resultCh := make(chan outcome, 1)
	go func() {
		_, err, seed, invite, server := runRoute(t, f, provider, ctx, f.serverPub)
		resultCh <- outcome{err: err, seed: seed, invite: invite, server: server}
	}()

	select {
	case <-f.requestReceived:
	case got := <-resultCh:
		t.Fatalf("enrollment ended before its request arrived: %v", got.err)
	case <-time.After(30 * time.Second): // a loaded machine needs time for the SSH handshake
		t.Fatal("request body was not fully received")
	}
	cancel()

	var got outcome
	select {
	case got = <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("enrollment did not stop after cancellation")
	}
	if got.err != ErrUncertain {
		t.Fatalf("error=%v want %v", got.err, ErrUncertain)
	}
	if !bytes.Equal(got.seed, make([]byte, len(got.seed))) || !bytes.Equal(got.invite, make([]byte, len(got.invite))) || !bytes.Equal(got.server, make([]byte, len(got.server))) {
		t.Fatal("enrollment inputs were not cleared")
	}
	select {
	case <-f.tunnelClosed:
	case <-time.After(time.Second):
		t.Fatal("SSH transport did not close after cancellation")
	}
	select {
	case <-f.closed:
	case <-time.After(time.Second):
		t.Fatal("SSH tunnel closure did not close the forwarded channel")
	}
	f.mu.Lock()
	requests, opens := f.requests, f.opens
	f.mu.Unlock()
	if requests != 1 || opens != 1 {
		t.Fatalf("requests=%d SSH channels=%d; want one each", requests, opens)
	}
	f.assertNoGatewayHit(t)
}

func TestEnrollmentRouteFailuresNoDirectConnectAndWipe(t *testing.T) {
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongHost, err := ssh.NewSignerFromKey(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		mode        string
		unreachable bool
		preCancel   bool
		wrongPin    bool
		want        error
	}{
		{"wrong host pin", "ok", false, false, true, ErrDefinite},
		{"unreachable SSH route", "ok", true, false, false, ErrDefinite},
		{"pre-cancel", "ok", false, true, false, ErrDefinite},
		{"may have sent", "drop", false, false, false, ErrUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRouteFixture(t, tc.mode)
			ctx := context.Background()
			if tc.preCancel {
				c, x := context.WithCancel(ctx)
				x()
				ctx = c
			}
			provider := routeProvider{pin: f.host.PublicKey(), address: f.listener.Addr().String(), gatewayPort: f.gatewayPort, unreachable: tc.unreachable}
			if tc.wrongPin {
				provider.pin = wrongHost.PublicKey()
			}
			pin := []byte(f.serverPub)
			_, got, seed, invite, serverKey := runRoute(t, f, provider, ctx, pin)
			if got != tc.want {
				t.Fatalf("error=%v want %v", got, tc.want)
			}
			if !bytes.Equal(seed, make([]byte, len(seed))) || !bytes.Equal(invite, make([]byte, len(invite))) || !bytes.Equal(serverKey, make([]byte, len(serverKey))) {
				t.Fatal("enrollment inputs were not cleared")
			}
			f.assertNoGatewayHit(t)
			f.mu.Lock()
			count := f.requests
			f.mu.Unlock()
			if (tc.unreachable || tc.wrongPin || tc.preCancel) && count != 0 {
				t.Fatal("refused SSH route reached the loopback endpoint")
			}
			if tc.name == "may have sent" && count != 1 {
				t.Fatalf("request count=%d; no retry permitted", count)
			}
		})
	}
}
