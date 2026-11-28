package sshtunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
)

type fixtureSigner struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
}

func (s fixtureSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.private, message), nil
}
func (s fixtureSigner) PublicKey() []byte { return append([]byte(nil), s.public...) }
func (s fixtureSigner) KID() string       { return jack.KeyID(s.public) }

func TestLoopbackAdapterCallCancellationClosesStalledExchange(t *testing.T) {
	f := newFixture(t, true, false, false)
	requestReceived := make(chan struct{})
	gatewayRead := make(chan error, 1)
	f.gateway = func(conn io.ReadWriteCloser) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			gatewayRead <- err
			return
		}
		_ = req.Body.Close()
		close(requestReceived)
		var one [1]byte
		_, err = conn.Read(one[:]) // The stalled response remains withheld until cancellation closes this channel.
		gatewayRead <- err
	}
	defer f.close(t)
	serverPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := f.open(t, "127.0.0.1:8080", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8080", tunnel.Dial)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8080/mcp", Audience: "acceptance", ServerKey: serverPub, Signer: fixtureSigner{userPriv, userPub}, Route: route, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	callDone := make(chan error, 1)
	var callWG sync.WaitGroup
	callWG.Add(1)
	go func() {
		defer callWG.Done()
		var out struct{}
		callDone <- adapter.Call(ctx, "svc.run", nil, &out)
	}()
	select {
	case <-requestReceived:
	case <-time.After(time.Second):
		t.Fatal("gateway did not receive the HTTP request")
	}
	cancel()
	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("canceled Call succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("Call cancellation stalled")
	}
	select {
	case err := <-gatewayRead:
		if err == nil {
			t.Fatal("gateway read remained open after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("gateway read did not unblock after cancellation")
	}
	callJoined := make(chan struct{})
	go func() { callWG.Wait(); close(callJoined) }()
	select {
	case <-callJoined:
	case <-time.After(time.Second):
		t.Fatal("Call goroutine did not join")
	}
}

func TestSignedLegacyLoopbackOverSSHDirectTCPIP(t *testing.T) {
	f := newFixture(t, true, false, false)
	defer f.close(t)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	userPub, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.gateway = func(conn io.ReadWriteCloser) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		auth, err := jack.ParseRequestAuth(req.Header.Values("Jack-Auth"))
		if err != nil {
			return
		}
		body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ok":true}}}`)
		ts := time.Now().Unix()
		kid := jack.KeyID(serverPub)
		sig := ed25519.Sign(serverPriv, []byte(jack.ResponseSigningString(200, auth.Sig, kid, ts, body)))
		responseAuth := jack.FormatResponseAuth(jack.ResponseAuth{Kid: kid, TS: ts, Sig: jack.EncodeBase64URL(sig)})
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nJack-Auth: "+responseAuth+"\r\n\r\n"+string(body))
	}
	tunnel, err := f.open(t, "127.0.0.1:8080", 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8080", tunnel.Dial)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8080/mcp", Audience: "acceptance", ServerKey: serverPub, Signer: fixtureSigner{userPriv, userPub}, Route: route, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if err = adapter.Call(context.Background(), "svc.run", nil, &out); err != nil || !out.OK {
		t.Fatalf("signed legacy exchange: %v, result=%+v", err, out)
	}
}
