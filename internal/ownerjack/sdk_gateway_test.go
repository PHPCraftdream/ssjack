package ownerjack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
)

// sdkGateway is a gateway built from the mcp-jack server SDK, so the client is
// checked against the real protocol and not against a copy of it.
func sdkGateway(t *testing.T, key ed25519.PrivateKey, state jackserver.StateStore) http.Handler {
	t.Helper()
	return encryptedGateway(t, key, state, jackserver.EncryptionOff, "echo")
}

func encryptedGateway(t *testing.T, key ed25519.PrivateKey, state jackserver.StateStore, mode jackserver.Encryption, tool string) http.Handler {
	t.Helper()
	verifier, err := jackserver.NewVerifier(jackserver.Config{
		Aud: "ownerjack-test", State: state, Nonces: jackserver.NewNonceStore(),
		Native: jackserver.NewNativeTools(jackserver.NativeOptions{}), Audit: jackserver.NewMemoryAuditSink(),
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := jackserver.NewHandler(jackserver.HandlerConfig{Verifier: verifier, ServerKey: key, Profile: jackserver.ProfileBoth, Encryption: mode},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var call struct {
				ID any `json:"id"`
			}
			body, _ := io.ReadAll(r.Body)
			_ = jsonUnmarshal(body, &call)
			reply, _ := jsonMarshal(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": map[string]any{
				"tools": []any{map[string]any{"name": tool, "inputSchema": map[string]any{"type": "object"}}}}})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(reply)
		}))
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func serveOnce(handler http.Handler, conn io.ReadWriter) {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	response := recorder.Result()
	response.ContentLength = int64(recorder.Body.Len())
	response.Close = true
	_ = response.Write(conn)
}

func TestEnrollmentAgainstTheServerSDK(t *testing.T) {
	state := jackserver.NewMemoryState()
	code, err := jackserver.BootstrapAdmin(state, time.Now().Unix(), 600, jackserver.NativeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(t *testing.T, f *routeFixture, seedByte byte) (Result, error) {
		t.Helper()
		provider := routeProvider{f: f, pin: f.host.PublicKey(), address: f.listener.Addr().String(), gatewayPort: f.gatewayPort}
		return Enroll(context.Background(), provider, EnrollmentConfig{GatewayPort: f.gatewayPort, Audience: "ownerjack-test", Name: "alice",
			Invite: []byte(code), Seed: bytes.Repeat([]byte{seedByte}, ed25519.SeedSize), ServerKey: append([]byte(nil), f.serverPub...),
			SSHServerID: "server", SSHAccount: "account", Timeout: 5 * time.Second})
	}

	first := newRouteFixture(t, "ok")
	gateway := sdkGateway(t, first.server, state)
	first.useSDK(gateway)
	result, err := enroll(t, first, 7)
	if err != nil || result.Name != "alice" || !result.Admin {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	keys := state.View().Keys
	if len(keys) != 1 || keys[0].Kid != result.KID {
		t.Fatalf("registered keys=%+v want only %s", keys, result.KID)
	}

	// The invite is single use: a second key must not enter with it.
	second := newRouteFixture(t, "ok")
	second.useSDK(sdkGateway(t, second.server, state))
	if _, err := enroll(t, second, 8); err != ErrUncertain {
		t.Fatalf("reused invite: err=%v want %v", err, ErrUncertain)
	}
	if keys := state.View().Keys; len(keys) != 1 {
		t.Fatalf("a reused invite registered a key: %+v", keys)
	}

	// The enrolled identity then makes ordinary signed calls.
	const target = "127.0.0.1:8190"
	route, err := mcpjack.NewLoopbackRoute(target, func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			serveOnce(gateway, far)
		}()
		return near, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mcpjack.NewSeedSigner(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://" + target + "/mcp", Audience: "ownerjack-test", ServerKey: first.serverPub, Signer: signer, Route: route, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := adapter.ListTools(context.Background())
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%d err=%v", len(tools), err)
	}
}

func TestInviteCodeIsNotSentToAForeignListener(t *testing.T) {
	f := newRouteFixture(t, "ok")
	var captured []byte
	f.useSDK(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadGateway)
	}))
	provider := routeProvider{f: f, pin: f.host.PublicKey(), address: f.listener.Addr().String(), gatewayPort: f.gatewayPort}
	if _, err, _, _, _ := runRoute(t, f, provider, context.Background(), f.serverPub); err != ErrUncertain {
		t.Fatalf("err=%v want %v", err, ErrUncertain)
	}
	select {
	case <-f.closed:
	case <-time.After(time.Second):
		t.Fatal("the listener did not finish")
	}
	raw := bytes.Repeat([]byte{1}, 32)
	if len(captured) == 0 || bytes.Contains(captured, []byte(routeInvite)) || bytes.Contains(captured, []byte(base64.StdEncoding.EncodeToString(raw))) {
		t.Fatal("the request is empty or reveals the invite code")
	}
}

// The adapter of an agent session, against every mode of the server.
func TestSessionAdapterEncryptionModes(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	state := jackserver.NewMemoryState()
	if err := state.Update(func(e *jackserver.StateEdit) error {
		user := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		e.PutKey(jackserver.RegistryEntry{Kid: jack.KeyID(user), PublicKey: jack.EncodeBase64URL(user), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The answer fits only if the envelope may exceed the limit of the content.
	tool := "marker-" + strings.Repeat("x", 256<<10-200)
	off, optional, required := jackserver.EncryptionOff, jackserver.EncryptionOptional, jackserver.EncryptionRequired
	for server, clients := range map[jackserver.Encryption]map[string]string{
		off:      {"off": "plain", "optional": "plain", "required": "refused"},
		optional: {"off": "plain", "optional": "encrypted", "required": "encrypted"},
		required: {"off": "refused", "optional": "encrypted", "required": "encrypted"},
	} {
		gateway := encryptedGateway(t, private, state, server, tool)
		for mode, want := range clients {
			var wire bytes.Buffer
			route := routeFunc(func(r *http.Request) (*http.Response, error) {
				recorder := httptest.NewRecorder()
				r = r.Clone(r.Context())
				r.Body = io.NopCloser(io.TeeReader(r.Body, &wire))
				r.RequestURI = r.URL.RequestURI()
				gateway.ServeHTTP(recorder, r)
				wire.Write(recorder.Body.Bytes())
				return recorder.Result(), nil
			})
			signer, err := mcpjack.NewSeedSigner(seed)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8190/mcp", Audience: "ownerjack-test", ServerKey: public, Signer: signer, Route: route, Timeout: 5 * time.Second, Encryption: mode})
			if err != nil {
				t.Fatal(err)
			}
			tools, err := adapter.ListTools(t.Context())
			visible := bytes.Contains(wire.Bytes(), []byte("marker-")) || bytes.Contains(wire.Bytes(), []byte("tools/list"))
			switch want {
			case "refused":
				if err != mcpjack.ErrEncryption || mode == "required" && visible {
					t.Errorf("server %s, client %s: %v, visible %v", server, mode, err, visible)
				}
			default:
				if err != nil || len(tools) != 1 || visible != (want == "plain") {
					t.Errorf("server %s, client %s: %d tools, %v, visible %v", server, mode, len(tools), err, visible)
				}
			}
			signer.Close()
		}
	}
}

type routeFunc func(*http.Request) (*http.Response, error)

func (f routeFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
