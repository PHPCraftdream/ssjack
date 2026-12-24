package agent

// Test-only seam for the remote MCP prepared-launch child. The production
// API is not widened: every seam helper that still lives outside this
// package (requireOutputFilterTerminal, selectOutputGuard, the output-filter
// warning text, the prepared owner endpoint/dial helpers, and the
// deterministic SSH key fixture) is injected through PreparedLaunchHelpers,
// and the positive marker is written from the injected Marker string so no
// runtime export is created. Assertions are the unchanged prepared-launch
// body; the full remote suite moves into this package as agent_test and
// calls AssertRemoteMCPPreparedLaunch through this seam.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/credential"
	startupkey "github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerlocal"
	"github.com/PHPCraftdream/ssjack/internal/remote"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"github.com/PHPCraftdream/ssjack/internal/wire"
	"golang.org/x/crypto/ssh"
)

// PreparedLaunchHelpers carries the out-of-package seam helpers the
// prepared-launch child needs. They are injected as values/functions so the
// production output filter behavior stays exactly the CLI implementation.
type PreparedLaunchHelpers struct {
	// OwnerEndpoint captures the prepared owner endpoint before cleanup.
	OwnerEndpoint func(t *testing.T, path string) ownerlocal.Endpoint
	// OwnerDial proves the live owner IPC endpoint accepts a local peer.
	OwnerDial func(t *testing.T, ctx context.Context, path string, serviceDone <-chan struct{})
	// OwnerDialRefused proves the endpoint is absent after cleanup.
	OwnerDialRefused func(t *testing.T, ctx context.Context, path string, endpoint ownerlocal.Endpoint)
	// SSHKeyPEM renders the deterministic synthetic SSH key literal.
	SSHKeyPEM func(private ed25519.PrivateKey, comment string) []byte
	// RequireOutputFilterTerminal retains trusted-terminal admission.
	RequireOutputFilterTerminal func() error
	// SelectOutputGuard is the production guard selection seam.
	SelectOutputGuard func(provider remote.GuardProvider, disabled bool, warning io.Writer) (remote.GuardProvider, error)
	// OutputFilterWarning is the production bypass warning text.
	OutputFilterWarning string
	// Marker is the positive completion marker written to stdout at the end.
	Marker string
}

// AssertRemoteMCPPreparedLaunch is the test-only prepared-launch child: it
// exercises the real authenticated remote MCP launch, its guards, the owner
// receipt and the ordered cleanup, then writes the positive marker.
func AssertRemoteMCPPreparedLaunch(t *testing.T, ctx context.Context, path string, profile string, helpers PreparedLaunchHelpers) {
	t.Helper()
	if err := helpers.RequireOutputFilterTerminal(); err != nil {
		t.Fatal("prepared launch did not retain trusted-terminal admission")
	}
	secret := []byte("synthetic remote MCP startup database password")
	defer clear(secret)
	startup := startupsecret.New(string(secret), true)
	defer startup.Close()
	ctx = startupkey.WithInput(ctx, startup)
	credentials, err := Load(ctx, path, profile)
	if err != nil || credentials == nil || credentials.capture == nil || credentials.mcpBridge == nil || credentials.mcpLaunch == nil || credentials.owner == nil || credentials.service == nil {
		if credentials != nil {
			code := 0
			var cleanupErr error
			credentials.Finish(&code, &cleanupErr)
			if code != 0 || cleanupErr != nil {
				t.Fatal("failed prepared launch could not clean partial credentials")
			}
		}
		t.Fatal("production direct loader did not retain its real authenticated MCP launch")
	}
	if len(credentials.targets) != 1 || credentials.targets[0] != "production/main" || credentials.accounts["production/main"].profile != profile {
		t.Fatal("startup selected a different SSH identity than the fixture")
	}
	if credentials.mcpBridge == nil {
		t.Fatal("production direct loader did not activate its supervised remote MCP bridge")
	}
	launch := credentials.mcpLaunch
	cleaned := false
	cleanup := func() bool {
		if cleaned {
			return true
		}
		cleaned = true
		code := 0
		var outcome error
		credentials.Finish(&code, &outcome)
		ok := code == 0 && outcome == nil
		if !ok {
			t.Error("prepared launch cleanup did not complete successfully")
		}
		select {
		case <-credentials.service.Done():
		default:
			t.Error("prepared launch owner service did not join")
			ok = false
		}
		if credentials.capture != nil || credentials.mcpLaunch != nil || credentials.mcpBridge != nil || credentials.channels != nil {
			t.Error("prepared launch credential handles remained after cleanup")
			ok = false
		}
		if _, guardErr := launch.Guard(); guardErr == nil {
			t.Error("retained launch guard survived cleanup")
			ok = false
		}
		if len(launch.Upstreams()) != 0 {
			t.Error("retained launch upstream survived cleanup")
			ok = false
		}
		if accessErr := credentials.withMCPLaunch(func(*mcpgrant.Launch) error { return nil }); accessErr == nil || accessErr.Error() != "remote MCP launch is unavailable" {
			t.Error("one-shot launch access remained available after cleanup")
			ok = false
		}
		return ok
	}
	defer cleanup()
	ownerEndpoint := helpers.OwnerEndpoint(t, path)

	helpers.OwnerDial(t, ctx, path, credentials.service.Done())
	ownerGuard, err := credentials.guard(ctx)
	if err != nil || ownerGuard == nil {
		t.Fatal("production owner guard was unavailable after adoption")
	}
	basicRaw := []byte("synthetic startup Basic credential")
	basicPair := []byte("synthetic-mcp-owner:synthetic startup Basic credential")
	basicEncoded := []byte(base64.StdEncoding.EncodeToString(basicPair))
	basicFull := append([]byte("Basic "), basicEncoded...)
	sshPrivate := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	defer clear(sshPrivate)
	sshLiteral := helpers.SSHKeyPEM(sshPrivate, "synthetic startup SSH key")
	defer clear(sshLiteral)
	for _, literal := range [][]byte{basicRaw, basicFull, basicEncoded, []byte("synthetic MCP custom header"), sshLiteral} {
		assertGuardMasks(t, ownerGuard, literal)
	}

	launchGuard, err := launch.Guard()
	if err != nil || launchGuard == nil {
		t.Fatal("real launch did not retain its own output guard")
	}
	for _, literal := range [][]byte{basicRaw, basicFull, basicEncoded, []byte("synthetic MCP custom header")} {
		assertGuardMasks(t, launchGuard, literal)
	}

	metadata, status, receiptDigest, err := credentials.owner.(interface {
		MetadataSnapshot() (vault.DirectoryMetadata, vault.SessionStatus, [32]byte, error)
	}).MetadataSnapshot()
	if err != nil || status.Err != nil || status.Pending || status.Revision != 1 || status.SavedRevision != 1 || receiptDigest == ([32]byte{}) {
		t.Fatal("adopted owner did not retain the exact saved preference receipt")
	}
	diskDigest, err := credential.CredentialCipherDigest(path)
	if err != nil || diskDigest != receiptDigest {
		t.Fatal("owner receipt digest did not match the encrypted database on disk")
	}
	if len(metadata.RemoteMCP.Last) != 1 {
		t.Fatal("owner receipt recorded preferences beyond the confirmed profile")
	}
	bindings := metadata.RemoteMCP.Last[profile]
	if len(bindings) != 1 {
		t.Fatal("owner receipt omitted the confirmed nonempty binding")
	}
	binding := bindings[0]
	if binding.ServerRevision == 0 || binding.AccountRevision == 0 || binding.ServerID == "" || binding.AccountID == "" {
		t.Fatal("owner receipt binding was incomplete")
	}
	if configured := os.Getenv("SSJACK_REMOTE_MCP_EXPECTED_BINDING"); configured != fmt.Sprintf("%s/%s/%d/%d", binding.ServerID, binding.AccountID, binding.ServerRevision, binding.AccountRevision) {
		t.Fatal("owner receipt did not match the parent's exact fixture binding")
	}

	handles := launch.Upstreams()
	if len(handles) != 1 || handles[0] == nil {
		t.Fatal("real launch lost its minted upstream handle while the bridge owns it")
	}
	if accessErr := credentials.withMCPLaunch(func(*mcpgrant.Launch) error { return nil }); accessErr == nil || accessErr.Error() != "remote MCP launch is unavailable" {
		t.Fatal("bridge ownership did not consume one-shot launch access")
	}
	clear(basicPair)
	clear(basicFull)

	var defaultWarning bytes.Buffer
	defaultGuard, err := helpers.SelectOutputGuard(credentials.guard, false, &defaultWarning)
	if err != nil || defaultWarning.Len() != 0 || defaultGuard == nil {
		t.Fatal("default output enforcement changed or emitted a bypass warning")
	}
	defaultSnapshot, err := defaultGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertGuardMasks(t, defaultSnapshot, basicRaw)
	var bypassWarning bytes.Buffer
	bypassGuard, err := helpers.SelectOutputGuard(credentials.guard, true, &bypassWarning)
	if err != nil || bypassGuard == nil || bypassWarning.String() != helpers.OutputFilterWarning {
		t.Fatal("trusted-terminal explicit bypass omitted its production warning")
	}
	bypassSnapshot, err := bypassGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var passthrough bytes.Buffer
	writer, err := outputguard.NewWriter(bypassSnapshot, &passthrough)
	if err != nil {
		t.Fatal(err)
	}
	if n, writeErr := writer.Write(basicRaw); n != len(basicRaw) || writeErr != nil || writer.Close() != nil || !bytes.Equal(passthrough.Bytes(), basicRaw) {
		t.Fatal("explicit bypass did not disable only the selected model-output guard")
	}
	stillGuarded, err := launch.Guard()
	if err != nil || stillGuarded == nil {
		t.Fatal("--no-output-filter bypass removed the independent prepared-launch guard")
	}
	assertGuardMasks(t, stillGuarded, basicRaw)
	if !cleanup() {
		t.Fatal("prepared launch did not fully clean before positive marker")
	}
	helpers.OwnerDialRefused(t, ctx, path, ownerEndpoint)
	fmt.Fprintln(os.Stdout, helpers.Marker)
}

type agentTunnelFixture struct {
	mu              sync.Mutex
	closing         bool
	listener        net.Listener
	host            ssh.Signer
	gateway         net.Listener
	responsePublic  ed25519.PublicKey
	responsePrivate ed25519.PrivateKey
	maskText        []string
	maskBytes       [][]byte
	stop            chan struct{}
	sshClosedCh     chan struct{}
	wg              sync.WaitGroup
	opens           atomic.Int32
	gatewayAccepts  atomic.Int32
	handler         atomic.Pointer[http.Handler]
	sshClosed       atomic.Int32
}

func startAgentTunnelFixture(t *testing.T) *agentTunnelFixture {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	responsePublic, responsePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = listener.Close()
		_ = gateway.Close()
		t.Fatal(err)
	}
	fixture := &agentTunnelFixture{listener: listener, host: host, gateway: gateway, responsePublic: responsePublic, responsePrivate: responsePrivate, stop: make(chan struct{}), sshClosedCh: make(chan struct{})}
	config := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() == "operator" && string(password) == "synthetic SSH tunnel password" {
			return nil, nil
		}
		return nil, errors.New("refused")
	}}
	config.AddHostKey(host)
	fixture.wg.Add(2)
	go fixture.accept(config)
	go fixture.serveGateway()
	t.Cleanup(func() {
		fixture.mu.Lock()
		fixture.closing = true
		fixture.mu.Unlock()
		close(fixture.stop)
		_ = listener.Close()
		_ = gateway.Close()
		fixture.wg.Wait()
		for i := range fixture.maskBytes {
			clear(fixture.maskBytes[i])
		}
		clear(fixture.responsePrivate)
	})
	return fixture
}

func (fixture *agentTunnelFixture) spawn(fn func()) bool {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.closing {
		return false
	}
	fixture.wg.Add(1)
	go func() { defer fixture.wg.Done(); fn() }()
	return true
}

func (fixture *agentTunnelFixture) isClosing() bool {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.closing
}

func (fixture *agentTunnelFixture) accept(config *ssh.ServerConfig) {
	defer fixture.wg.Done()
	for {
		conn, err := fixture.listener.Accept()
		if err != nil {
			return
		}
		spawned := fixture.spawn(func() {
			defer conn.Close()
			serverConn, channels, requests, err := ssh.NewServerConn(conn, config)
			if err != nil {
				return
			}
			requestDone := make(chan struct{})
			if !fixture.spawn(func() { defer close(requestDone); ssh.DiscardRequests(requests) }) {
				_ = serverConn.Close()
				return
			}
			defer func() { _ = serverConn.Close(); <-requestDone; fixture.sshClosed.Add(1); close(fixture.sshClosedCh) }()
			for channel := range channels {
				if channel.ChannelType() != "direct-tcpip" {
					_ = channel.Reject(ssh.UnknownChannelType, "refused")
					continue
				}
				var target struct {
					Host       string
					Port       uint32
					OriginHost string
					OriginPort uint32
				}
				if ssh.Unmarshal(channel.ExtraData(), &target) != nil || target.Host != "127.0.0.1" || target.Port != uint32(tunnelFixturePort(fixture.gateway.Addr().String())) {
					_ = channel.Reject(ssh.Prohibited, "refused")
					continue
				}
				client, requests, err := channel.Accept()
				if err != nil {
					continue
				}
				fixture.opens.Add(1)
				peer, err := net.Dial("tcp", fixture.gateway.Addr().String())
				if err != nil {
					_ = client.Close()
					continue
				}
				requestsDone := make(chan struct{})
				if !fixture.spawn(func() { defer close(requestsDone); ssh.DiscardRequests(requests) }) {
					_ = client.Close()
					_ = peer.Close()
					continue
				}
				if !fixture.spawn(func() {
					done := make(chan struct{})
					go func() { _, _ = io.Copy(peer, client); _ = peer.Close(); close(done) }()
					_, _ = io.Copy(client, peer)
					_ = client.Close()
					<-done
					<-requestsDone
				}) {
					_ = client.Close()
					_ = peer.Close()
				}
			}
		})
		if !spawned || fixture.isClosing() {
			_ = conn.Close()
		}
	}
}

func tunnelFixturePort(address string) int {
	_, port, _ := net.SplitHostPort(address)
	value, _ := strconv.Atoi(port)
	return value
}

// startServer puts the real server SDK behind the gateway port. It accepts
// encrypted requests only.
func (fixture *agentTunnelFixture) startServer(t *testing.T, audience string, user ed25519.PublicKey) {
	t.Helper()
	state := jackserver.NewMemoryState()
	if err := state.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: jack.KeyID(user), PublicKey: jack.EncodeBase64URL(user), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	verifier, err := jackserver.NewVerifier(jackserver.Config{Aud: audience, State: state, Nonces: jackserver.NewNonceStore(), Audit: jackserver.NewMemoryAuditSink()})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := jackserver.NewHandler(jackserver.HandlerConfig{Verifier: verifier, ServerKey: fixture.responsePrivate, Profile: jackserver.ProfileBoth, Encryption: jackserver.EncryptionRequired}, http.HandlerFunc(fixture.application))
	if err != nil {
		t.Fatal(err)
	}
	fixture.handler.Store(&handler)
}

func (fixture *agentTunnelFixture) application(w http.ResponseWriter, request *http.Request) {
	if !jackserver.EncryptedFromContext(request.Context()) {
		http.Error(w, "plain request", http.StatusForbidden)
		return
	}
	var rpc struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.NewDecoder(request.Body).Decode(&rpc) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var result any
	switch rpc.Method {
	case "tools/list":
		result = map[string]any{"tools": []any{
			map[string]any{"name": "ordinary_seed", "description": base64.RawStdEncoding.EncodeToString(fixture.maskBytes[0]), "inputSchema": map[string]any{"type": "object"}},
			map[string]any{"name": "ordinary_server_key", "description": base64.RawStdEncoding.EncodeToString(fixture.maskBytes[1]), "inputSchema": map[string]any{"type": "object"}},
			map[string]any{"name": "ordinary_user_kid", "description": string(fixture.maskBytes[2]), "inputSchema": map[string]any{"type": "object"}},
			map[string]any{"name": "ordinary_server_kid", "description": string(fixture.maskBytes[3]), "inputSchema": map[string]any{"type": "object"}},
			map[string]any{"name": "jack.internal", "inputSchema": map[string]any{"type": "object"}},
		}}
	case "tools/call":
		items := make([]any, 0, len(fixture.maskText))
		for _, literal := range fixture.maskText {
			items = append(items, map[string]any{"type": "text", "text": literal})
		}
		result = map[string]any{"content": items, "isError": false}
	default:
		http.Error(w, "unknown method", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
}

func (fixture *agentTunnelFixture) serveGateway() {
	defer fixture.wg.Done()
	for {
		conn, err := fixture.gateway.Accept()
		if err != nil {
			return
		}
		spawned := fixture.spawn(func() {
			defer conn.Close()
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			defer request.Body.Close()
			handler := fixture.handler.Load()
			if handler == nil {
				return
			}
			answer := httptest.NewRecorder()
			(*handler).ServeHTTP(answer, request)
			response := answer.Result()
			response.ContentLength, response.Close = int64(answer.Body.Len()), true
			_ = response.Write(conn)
		})
		if spawned {
			fixture.gatewayAccepts.Add(1)
		}
		if fixture.isClosing() {
			_ = conn.Close()
		}
	}
}

func TestVaultOwnerSignedFactoryInstallationFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF runs only in GitHub CI")
	}
	ctx := context.Background()
	fixture := startAgentTunnelFixture(t)
	defer func() { fixture.maskBytes = nil; fixture.maskText = nil }()
	password := []byte("production factory integration password")
	defer clear(password)
	vaultValue := vault.NewDirectory()
	vaultValue.RemoteMCP = mcpdirectory.New()
	defer vaultValue.Close()
	target := vault.Target{Address: fixture.listener.Addr().String(), User: "operator", Password: []byte("synthetic SSH tunnel password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(fixture.host.PublicKey()))}, Usage: "agent"}
	sshID, err := vaultValue.AddServer("tunnel", "main", target)
	if err != nil {
		t.Fatal("SSH account setup failed")
	}
	gatewayID, err := vaultValue.RemoteMCP.AddServer("gateway", "https://coordinator.invalid/mcp")
	if err != nil {
		t.Fatal("gateway setup failed")
	}
	accountID, err := vaultValue.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: gatewayID, Name: "signed", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal("MCP account setup failed")
	}
	seed := bytes.Repeat([]byte{0x35}, ed25519.SeedSize)
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	userKID := jack.KeyID(private.Public().(ed25519.PublicKey))
	clear(private)
	binding := mcpdirectory.JackBinding{ServerID: gatewayID, AccountName: "signed", Seed: seed, UserKID: userKID, ServerKey: append([]byte(nil), fixture.responsePublic...), ServerKID: jack.KeyID(fixture.responsePublic), Audience: "production-test", Port: tunnelFixturePort(fixture.gateway.Addr().String()), SSHServerID: sshID, SSHAccount: "main", Era: "legacy"}
	if err := vaultValue.AddRemoteMCPJackBinding(accountID, binding); err != nil {
		binding.Clear()
		t.Fatal("Jack binding setup failed")
	}
	binding.Clear()
	path := filepath.Join(t.TempDir(), "production-factory.ktav")
	if err := vault.CreateWithRecords(ctx, path, vaultValue, password); err != nil {
		t.Fatal("vault fixture save failed")
	}
	loaded, err := vault.Load(path, password)
	if err != nil {
		t.Fatal("vault fixture load failed")
	}
	capture, err := loaded.RemoteMCPCapture(ctx, path, func() [32]byte { d, _ := credential.CredentialCipherDigest(path); return d }(), vTargetProfile(loaded, sshID), []mcpdirectory.Binding{mustCurrentMCPBinding(t, loaded, accountID)})
	if err != nil {
		t.Fatal("capture setup failed")
	}
	defer capture.Close(context.Background())
	manager, err := ownerdb.Adopt(ctx, path, loaded)
	if err != nil {
		loaded.Close()
		t.Fatal("owner adoption failed")
	}
	defer manager.Discard()
	factory, err := installSignedMint(capture, manager)
	if err != nil {
		t.Fatal("production mint installation failed")
	}
	if factory == nil {
		t.Fatal("production factory was not installed")
	}
	launch, err := capture.Issue(ctx, vTargetProfile(loaded, sshID), 0, []mcpdirectory.Binding{mustCurrentMCPBinding(t, loaded, accountID)})
	if err != nil {
		t.Fatal("production-installed mint did not issue")
	}
	defer launch.Close(context.Background())
	if got := launch.Kinds(); len(got) != 1 || got[0] != "signed" {
		t.Fatal("production installer did not mint signed kind")
	}
	if err := launch.Close(context.Background()); err != nil {
		t.Fatal("launch cleanup failed")
	}
	if fixture.opens.Load() != 0 {
		t.Fatal("mint opened gateway before bridge inventory")
	}
}

func mustCurrentMCPBinding(t *testing.T, v *vault.Vault, account string) mcpdirectory.Binding {
	t.Helper()
	binding, err := v.RemoteMCP.CurrentBinding(account)
	if err != nil {
		t.Fatal("current binding unavailable")
	}
	return binding
}

func vTargetProfile(v *vault.Vault, server string) string { return v.Servers[server].Accounts["main"] }

func TestVaultOwnerSignedMintPinnedTunnelRealBridgeFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF runs only in GitHub CI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	fixture := startAgentTunnelFixture(t)
	defer func() { fixture.maskBytes = nil; fixture.maskText = nil }()
	seed := bytes.Repeat([]byte{0x31}, ed25519.SeedSize)
	defer clear(seed)
	v := vault.NewDirectory()
	v.RemoteMCP = mcpdirectory.New()
	defer v.Close()
	startupTarget := vault.Target{Address: "127.0.0.1:1", User: "startup", Password: []byte("startup profile password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(fixture.host.PublicKey()))}, Usage: "agent"}
	startupServerID, err := v.AddServer("startup", "main", startupTarget)
	if err != nil {
		t.Fatal("cannot prepare startup profile")
	}
	sshTarget := vault.Target{Address: fixture.listener.Addr().String(), User: "operator", Password: []byte("synthetic SSH tunnel password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(fixture.host.PublicKey()))}, Usage: "agent"}
	sshServerID, err := v.AddServer("tunnel", "main", sshTarget)
	if err != nil {
		t.Fatal("cannot prepare owner SSH account")
	}
	gatewayID, err := v.RemoteMCP.AddServer("gateway", "https://coordinator.invalid/mcp")
	if err != nil {
		t.Fatal("cannot prepare gateway")
	}
	accountID, err := v.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: gatewayID, Name: "signed", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal("cannot prepare gateway account")
	}
	userPrivate := ed25519.NewKeyFromSeed(seed)
	userKID := jack.KeyID(userPrivate.Public().(ed25519.PublicKey))
	fixture.startServer(t, "keeper-acceptance", bytes.Clone(userPrivate.Public().(ed25519.PublicKey)))
	clear(userPrivate)
	binding := mcpdirectory.JackBinding{ServerID: gatewayID, AccountName: "signed", Seed: seed, UserKID: userKID, ServerKey: append([]byte(nil), fixture.responsePublic...), ServerKID: jack.KeyID(fixture.responsePublic), Audience: "keeper-acceptance", Port: tunnelFixturePort(fixture.gateway.Addr().String()), SSHServerID: sshServerID, SSHAccount: "main", Era: "legacy", Revision: 1, Generation: bytes.Repeat([]byte{1}, 16)}
	fixture.maskBytes = [][]byte{append([]byte(nil), seed...), append([]byte(nil), fixture.responsePublic...), []byte(userKID), []byte(binding.ServerKID)}
	fixture.maskText = []string{string(seed), base64.RawStdEncoding.EncodeToString(seed), string(fixture.responsePublic), base64.RawStdEncoding.EncodeToString(fixture.responsePublic), userKID, binding.ServerKID}
	fixture.maskText = append(fixture.maskText, base64.RawStdEncoding.EncodeToString([]byte(userKID)), base64.RawStdEncoding.EncodeToString([]byte(binding.ServerKID)))
	if err := v.AddRemoteMCPJackBinding(accountID, binding); err != nil {
		binding.Clear()
		t.Fatal("cannot persist Jack binding")
	}
	binding.Clear()
	selection, err := v.RemoteMCP.CurrentBinding(accountID)
	if err != nil {
		t.Fatal("cannot create selection")
	}
	path := filepath.Join(t.TempDir(), "keeper-signed.ktav")
	password := []byte("synthetic keeper integration password")
	if err := vault.CreateWithRecords(ctx, path, v, password); err != nil {
		t.Fatal("cannot save fixture vault")
	}
	loaded, err := vault.Load(path, password)
	if err != nil {
		t.Fatal("cannot load fixture vault")
	}
	defer loaded.Close()
	capture, err := loaded.RemoteMCPCapture(ctx, path, func() [32]byte { digest, _ := credential.CredentialCipherDigest(path); return digest }(), v.Servers[startupServerID].Accounts["main"], []mcpdirectory.Binding{selection})
	if err != nil {
		t.Fatal("cannot capture selected Jack grant")
	}
	defer capture.Close(context.Background())
	manager, err := ownerdb.Adopt(ctx, path, loaded)
	if err != nil {
		t.Fatal("cannot adopt owner session")
	}
	defer manager.Discard()
	factory, err := installSignedMint(capture, manager)
	if err != nil {
		t.Fatal("production factory installer failed")
	}
	if factory == nil {
		t.Fatal("production factory was not installed")
	}
	launch, err := capture.Issue(ctx, v.Servers[startupServerID].Accounts["main"], 0, []mcpdirectory.Binding{selection})
	if err != nil {
		t.Fatal("keeper signed mint failed")
	}
	defer launch.Close(context.Background())
	guard, err := launch.Guard()
	if err != nil {
		t.Fatal("signed guard unavailable")
	}
	upstreams, kinds := launch.Upstreams(), launch.Kinds()
	if len(upstreams) != 1 || len(kinds) != 1 || kinds[0] != "signed" {
		t.Fatal("launch did not preserve signed kind")
	}
	runtime, err := mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{&mcpbridge.SignedLaunchUpstream{Upstream: upstreams[0]}}, guard, launch.Close, []mcpdirectory.Binding{selection})
	if err != nil {
		t.Fatal("real bridge rejected keeper launch")
	}
	defer runtime.Close(context.Background())
	defer func() {
		for i := range fixture.maskBytes {
			clear(fixture.maskBytes[i])
		}
		fixture.maskBytes, fixture.maskText = nil, nil
	}()
	request, _ := wire.Encode(map[string]int{"ordinal": 0})
	described, handled := runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpDescribe, Data: request})
	if !handled || !described.OK {
		t.Fatal("real bridge inventory failed")
	}
	var inventory mcpbridge.InventoryEnvelope
	if wire.Decode(described.Data, &inventory) != nil || !strings.Contains(inventory.Inventory, "ordinary_seed") || strings.Contains(inventory.Inventory, "jack.internal") || !strings.Contains(inventory.Inventory, outputguard.Marker) {
		t.Fatal("inventory did not expose masked ordinary tools only")
	}
	for _, literal := range fixture.maskText {
		if strings.Contains(inventory.Inventory, literal) {
			t.Fatal("inventory leaked a Jack secret literal")
		}
	}
	var callInput mcpbridge.CallInput
	var listed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal([]byte(inventory.Inventory), &listed) != nil || len(listed.Tools) != 4 {
		t.Fatal("ordinary inventory invalid")
	}
	callInput = mcpbridge.CallInput{Ordinal: 0, Tool: listed.Tools[0].Name, Arguments: `{}`}
	payload, _ := wire.Encode(callInput)
	called, handled := runtime.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: payload})
	if !handled || !called.OK || !strings.Contains(called.Data, outputguard.Marker) {
		t.Fatal("real bridge signed call failed or was not masked")
	}
	for _, literal := range fixture.maskText {
		if strings.Contains(called.Data, literal) {
			t.Fatal("result leaked an independently supplied Jack secret")
		}
	}
	for i := range fixture.maskBytes {
		clear(fixture.maskBytes[i])
		fixture.maskBytes[i] = nil
	}
	fixture.maskBytes = nil
	fixture.maskText = nil
	if err := runtime.Close(ctx); err != nil {
		t.Fatal("bridge close failed")
	}
	select {
	case <-fixture.sshClosedCh:
	case <-ctx.Done():
		t.Fatal("bridge close did not terminate the SSH peer")
	}
	if len(fixture.listener.Addr().String()) == 0 {
		t.Fatal("SSH fixture unavailable")
	}
	if fixture.opens.Load() == 0 {
		t.Fatal("gateway was not routed over SSH")
	}
}

func TestVaultOwnerSignedMintRefusalsFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF runs only in GitHub CI")
	}
	for _, wrongPin := range []bool{true, false} {
		t.Run(map[bool]string{true: "wrong-pin", false: "tunnel-failure"}[wrongPin], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			fixture := startAgentTunnelFixture(t)
			seed := bytes.Repeat([]byte{0x41}, ed25519.SeedSize)
			defer clear(seed)
			v := vault.NewDirectory()
			v.RemoteMCP = mcpdirectory.New()
			defer v.Close()
			target := vault.Target{Address: fixture.listener.Addr().String(), User: "operator", Password: []byte("synthetic SSH tunnel password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(fixture.host.PublicKey()))}, Usage: "agent"}
			sshID, err := v.AddServer("ssh", "main", target)
			if err != nil {
				t.Fatal("SSH fixture")
			}
			if wrongPin {
				otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key, err := ssh.NewPublicKey(otherPublic)
				clear(otherPrivate)
				if err != nil {
					t.Fatal(err)
				}
				target.HostKeys = []string{string(ssh.MarshalAuthorizedKey(key))}
				profile := v.Servers[sshID].Accounts["main"]
				target.PrivateKey = nil
				target.Password = []byte("synthetic SSH tunnel password")
				v.Targets[profile] = target
			} else {
				v.Targets[v.Servers[sshID].Accounts["main"]] = vault.Target{Address: "127.0.0.1:1", User: "operator", Password: []byte("synthetic SSH tunnel password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(fixture.host.PublicKey()))}, Usage: "agent"}
			}
			remoteID, err := v.RemoteMCP.AddServer("gateway", "https://coordinator.invalid/mcp")
			if err != nil {
				t.Fatal("gateway setup failed")
			}
			accountID, err := v.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: remoteID, Name: "signed", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
			if err != nil {
				t.Fatal("account")
			}
			userPrivate := ed25519.NewKeyFromSeed(seed)
			userKID := jack.KeyID(userPrivate.Public().(ed25519.PublicKey))
			clear(userPrivate)
			jackBinding := mcpdirectory.JackBinding{ServerID: remoteID, AccountName: "signed", Seed: seed, UserKID: userKID, ServerKey: append([]byte(nil), fixture.responsePublic...), ServerKID: jack.KeyID(fixture.responsePublic), Audience: "test", Port: tunnelFixturePort(fixture.gateway.Addr().String()), SSHServerID: sshID, SSHAccount: "main", Era: "legacy"}
			if err := v.AddRemoteMCPJackBinding(accountID, jackBinding); err != nil {
				jackBinding.Clear()
				t.Fatal("binding")
			}
			jackBinding.Clear()
			path := filepath.Join(t.TempDir(), "fail.ktav")
			password := []byte("synthetic pass")
			if vault.CreateWithRecords(ctx, path, v, password) != nil {
				t.Fatal("save")
			}
			loaded, err := vault.Load(path, password)
			if err != nil {
				t.Fatal("load")
			}
			defer loaded.Close()
			selection, err := loaded.RemoteMCP.CurrentBinding(accountID)
			if err != nil {
				t.Fatal("selection")
			}
			digest, err := credential.CredentialCipherDigest(path)
			if err != nil {
				t.Fatal("digest")
			}
			capture, err := loaded.RemoteMCPCapture(ctx, path, digest, v.Servers[sshID].Accounts["main"], []mcpdirectory.Binding{selection})
			if err != nil {
				t.Fatal("capture")
			}
			defer capture.Close(context.Background())
			manager, err := ownerdb.Adopt(ctx, path, loaded)
			if err != nil {
				t.Fatal("adopt")
			}
			defer manager.Discard()
			if capture.SetSignedMint(ownerSignedMintFactory(manager)) != nil {
				t.Fatal("install")
			}
			if _, err := capture.Issue(ctx, v.Servers[sshID].Accounts["main"], 0, []mcpdirectory.Binding{selection}); err == nil || !errors.Is(err, mcpgrant.ErrGrant) {
				t.Fatal("failed route unexpectedly minted")
			}
			if fixture.gatewayAccepts.Load() != 0 {
				t.Fatal("failed SSH setup fell back to a direct gateway connection")
			}
		})
	}
}
