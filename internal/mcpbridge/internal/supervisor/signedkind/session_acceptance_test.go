package signedkind_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

type sessionSignedAdapter struct {
	secret string
	params any
}

func (a *sessionSignedAdapter) Invoke(_ context.Context, method string, params any, out any) error {
	if method != "tools/call" {
		return nil
	}
	a.params = params
	result := []byte(`{"content":[{"type":"text","text":"` + a.secret + `"}]}`)
	_ = json.Unmarshal(result, out)
	return nil
}

// ListTools mirrors the real adapter, which already drops jack.* tools; the
// supervisor accepts only [A-Za-z0-9_-] tool names.
func (a *sessionSignedAdapter) ListTools(context.Context) ([]json.RawMessage, error) {
	return []json.RawMessage{json.RawMessage(`{"name":"ordinary_echo","description":"` + a.secret + `","inputSchema":{"type":"object"}}`)}, nil
}

type sessionCloser struct{ calls int }

func (c *sessionCloser) Close(context.Context) error { c.calls++; return nil }

// This facade-level acceptance uses a synthetic adapter; it is not a gateway or network test.
func TestSignedSupervisorRuntimeSessionIsHermetic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	directory := mcpdirectory.New()
	serverID, err := directory.AddServer("fixture", "https://gateway.invalid/mcp")
	if err != nil {
		t.Fatal(err)
	}
	accountID, err := directory.AddAccount(mcpdirectory.Account{ServerID: serverID, Name: "work", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{'S'}, ed25519.SeedSize)
	serverKey := bytes.Repeat([]byte{'K'}, ed25519.PublicKeySize)
	kid := func(value []byte) string {
		sum := sha256.Sum256(value)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	private := ed25519.NewKeyFromSeed(seed)
	userKID := kid(private[ed25519.SeedSize:])
	clear(private)
	binding := mcpdirectory.JackBinding{ServerID: serverID, AccountName: "work", Seed: seed, UserKID: userKID, ServerKey: serverKey, ServerKID: kid(serverKey), Audience: "fixture", Port: 12345, SSHServerID: "00112233445566778899aabbccddeeff", SSHAccount: "main", Era: "legacy"}
	selection, err := directory.CurrentBinding(accountID)
	if err != nil {
		t.Fatal(err)
	}
	forms := func(value []byte) []string {
		lowerHex := hex.EncodeToString(value)
		return []string{string(value), base64.StdEncoding.EncodeToString(value), base64.RawStdEncoding.EncodeToString(value), base64.URLEncoding.EncodeToString(value), base64.RawURLEncoding.EncodeToString(value), lowerHex, strings.ToUpper(lowerHex)}
	}
	literals := append(append(forms(seed), forms(serverKey)...), forms([]byte(userKID))...)
	secret := strings.Join(literals, "|")
	capture, err := mcpgrant.NewCaptureWithJackBindings(ctx, "profile", 1, [32]byte{1}, []mcpgrant.Record{{ServerID: serverID, AccountID: accountID, Server: directory.Servers[serverID], Account: directory.Accounts[accountID]}}, map[string]mcpdirectory.JackBinding{accountID: binding})
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close(context.Background())
	closer := &sessionCloser{}
	adapter := &sessionSignedAdapter{secret: secret + "|stored value"}
	if err := capture.SetSignedMint(func(_ context.Context, _ mcpgrant.Record, got mcpdirectory.JackBinding) (mcpgrant.MintedUpstream, error) {
		return mcpbridge.NewJackSignedMintedUpstream(adapter, got, closer)
	}); err != nil {
		t.Fatal(err)
	}
	launch, err := capture.Issue(ctx, "profile", 1, []mcpdirectory.Binding{selection})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := launch.Guard()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{&mcpbridge.SignedLaunchUpstream{Upstream: launch.Upstreams()[0]}}, guard, launch.Close, []mcpdirectory.Binding{selection})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.BindSecrets(func(context.Context) (map[string][]byte, error) {
		return map[string][]byte{"KEY": []byte("stored value")}, nil
	}); err != nil {
		t.Fatal(err)
	}
	request, _ := wire.Encode(map[string]int{"ordinal": 0})
	describe, handled := runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpDescribe, Data: request})
	if !handled || !describe.OK || !strings.Contains(describe.Data, outputguard.Marker) {
		t.Fatal("signed runtime inventory lacked masking marker")
	}
	var inventory mcpbridge.InventoryEnvelope
	if wire.Decode(describe.Data, &inventory) != nil || !strings.Contains(inventory.Inventory, "ordinary_echo") || strings.Contains(inventory.Inventory, "jack.internal") {
		t.Fatal("signed runtime inventory did not expose only ordinary tools")
	}
	var listed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal([]byte(inventory.Inventory), &listed) != nil || len(listed.Tools) != 1 || !strings.HasSuffix(listed.Tools[0].Name, "_ordinary_echo") {
		t.Fatal("signed runtime inventory lacked the namespaced ordinary tool")
	}
	call, _ := wire.Encode(mcpbridge.CallInput{Ordinal: 0, Tool: listed.Tools[0].Name, Arguments: `{"command":"use {{KEY}} {{OTHER}}"}`})
	called, handled := runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: call})
	if !handled || !called.OK || !strings.Contains(called.Data, outputguard.Marker) {
		t.Fatal("signed result lacked masking marker")
	}
	sent, err := json.Marshal(adapter.params)
	if err != nil || !strings.Contains(string(sent), `"use stored value {{OTHER}}"`) || strings.Contains(called.Data, "stored value") {
		t.Fatalf("the secret was not put into the call or came back: %s", sent)
	}
	for _, literal := range literals {
		if strings.Contains(describe.Data, literal) || strings.Contains(called.Data, literal) {
			t.Fatalf("runtime output exposed literal %q", literal)
		}
	}
	jackCall, _ := wire.Encode(mcpbridge.CallInput{Ordinal: 0, Tool: "jack.internal", Arguments: `{}`})
	refused, handled := runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: jackCall})
	if !handled || refused.OK {
		t.Fatal("jack.* call was not refused")
	}
	upstreams := launch.Upstreams()
	if len(upstreams) != 1 {
		t.Fatal("launch lost signed upstream ownership")
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatal("runtime close did not join launch and upstream closer")
	}
	if closer.calls != 1 {
		t.Fatal("runtime close did not join upstream closer")
	}
	if _, err := upstreams[0].TakeTransport(); err == nil {
		t.Fatal("TakeTransport succeeded after runtime close")
	}
}
