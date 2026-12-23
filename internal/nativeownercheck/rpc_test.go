package nativeownercheck

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/keyfile"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerbackend"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerlocal"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownerrpc"
	"github.com/PHPCraftdream/ssjack/internal/sshtunnel"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"golang.org/x/crypto/ssh"
)

type rpcHandler struct {
	calls atomic.Int32
	value []byte
	reply ownerpacket.Reply
}

func (h *rpcHandler) Dispatch(ctx context.Context, command *ownerpacket.Command) ownerpacket.Reply {
	h.calls.Add(1)
	if ctx.Err() != nil || command.Secret == nil || !bytes.Equal(command.Secret.Value, h.value) || command.Revision == nil || *command.Revision != 7 {
		return ownerpacket.Reply{ErrorCode: "invalid"}
	}
	return h.reply
}

func verifyOwnerRPC(t *testing.T, ctx context.Context) {
	t.Helper()
	password := []byte("synthetic native owner RPC password")
	defer clear(password)
	serverKey, err := keyfile.NewUnlocked(password, 2)
	must(t, err)
	defer serverKey.Close()
	stored, err := serverKey.Seal([]byte("synthetic owner RPC database payload"))
	must(t, err)
	plaintext, clientKey, err := keyfile.Unlock(stored, password)
	must(t, err)
	clear(plaintext)
	defer clientKey.Close()
	path := filepath.Join(t.TempDir(), "owner-rpc.ktav")
	must(t, os.WriteFile(path, stored, 0600))
	endpoint, err := ownerlocal.Identity(path)
	must(t, err)
	listener, err := ownerlocal.Listen(path)
	must(t, err)
	defer listener.Close()
	serverPeer, err := ownerpacket.NewServer(serverKey, endpoint.Binding, sha256.Sum256(stored))
	must(t, err)
	defer serverPeer.Close()
	value := []byte("synthetic native private RPC command value")
	defer clear(value)
	handler := &rpcHandler{value: value, reply: ownerpacket.Reply{
		Metadata: ownerpacket.Metadata{RemoteMCP: mcpdirectory.Metadata{
			Servers:  []mcpdirectory.ServerMetadata{{ID: "synthetic-server", Name: "remote", URL: "https://mcp.invalid/mcp", Enabled: true, Revision: 3}},
			Accounts: []mcpdirectory.AccountMetadata{{ID: "synthetic-account", ServerID: "synthetic-server", Name: "main", Authentication: "bearer", CredentialSet: true, Enabled: true, Revision: 4}},
			Last:     map[string][]mcpdirectory.Binding{"synthetic-profile": {{ServerID: "synthetic-server", AccountID: "synthetic-account", ServerRevision: 3, AccountRevision: 4}}},
		}}, Status: ownerpacket.Status{Revision: 8, SavedRevision: 8, CipherDigest: sha256.Sum256(stored)},
	}}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept(lifetime)
		if err != nil {
			done <- err
			return
		}
		done <- ownerrpc.ServePeer(lifetime, connection, serverPeer, handler)
	}()
	defer func() {
		// Every failure joins the peer before either borrowed key closes.
		cancel()
		listener.Close()
		if err := <-done; err == nil {
			t.Error("closed native owner RPC unexpectedly retained its peer loop")
		}
	}()
	connection, err := ownerlocal.Dial(ctx, path)
	must(t, err)
	defer connection.Close()
	clientPeer, err := ownerpacket.NewClient(clientKey, endpoint.Binding)
	must(t, err)
	defer clientPeer.Close()
	client, err := ownerrpc.Attach(ctx, connection, clientPeer)
	must(t, err)
	defer client.Close()
	revision := uint64(7)
	command := ownerpacket.Command{Operation: "secret", Revision: &revision, Secret: &ownerpacket.SecretChange{Action: "add", Name: "token", Value: value, MediaType: "text/plain"}}
	reply, err := client.Call(ctx, command)
	must(t, err)
	if !reflect.DeepEqual(reply, handler.reply) || handler.calls.Load() != 1 {
		t.Fatal("native authenticated RPC changed metadata, dispatched twice or lost its receipt")
	}
	client.Close()
	if _, err := client.Call(ctx, command); !errors.Is(err, ownerpacket.ErrAuthentication) || handler.calls.Load() != 1 {
		t.Fatal("closed native RPC replayed a mutation")
	}
	if _, err := serverKey.Seal([]byte("parent context remains live")); err != nil {
		t.Fatal("closing an RPC peer closed its borrowed parent context")
	}
}

type nativeJackGateway struct {
	sshListener  net.Listener
	gateway      net.Listener
	http         *http.Server
	hostSigner   ssh.Signer
	hostKey      ssh.PublicKey
	serverPriv   ed25519.PrivateKey
	serverPub    ed25519.PublicKey
	sshDone      chan struct{}
	sessionsDone chan struct{}
	sessionsOnce sync.Once
	httpDone     chan struct{}

	mu              sync.Mutex
	sshSessions     int
	listenerClosed  bool
	mode            string
	invite          string
	inviteUsed      bool
	enrollRequests  int
	gatewayRequests int
	toolsList       int
	toolsCall       int
	forwarded       []string
	passwordAuth    int
	sshAccepted     int
	signedEnroll    bool
	signedToolsList bool
	signedToolsCall bool
	lastKID         string
	userPublic      []byte
	invalidRequests int
}

type nativeJackGatewayStats struct {
	enrollRequests  int
	gatewayRequests int
	toolsList       int
	toolsCall       int
	forwarded       []string
	passwordAuth    int
	sshAccepted     int
	signedEnroll    bool
	signedToolsList bool
	signedToolsCall bool
	inviteUsed      bool
	lastKID         string
	invalidRequests int
}

func newNativeJackGateway(t *testing.T) *nativeJackGateway {
	t.Helper()
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("could not create SSH fixture key")
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal("could not create SSH fixture signer")
	}
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("could not create gateway fixture key")
	}
	sshListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("could not listen for SSH fixture")
	}
	gateway, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = sshListener.Close()
		t.Fatal("could not listen for gateway fixture")
	}
	fixture := &nativeJackGateway{
		sshListener: sshListener, gateway: gateway, hostSigner: hostSigner,
		hostKey: hostSigner.PublicKey(), serverPriv: serverPrivate, serverPub: serverPublic,
		sshDone: make(chan struct{}), sessionsDone: make(chan struct{}), httpDone: make(chan struct{}),
	}
	fixture.http = &http.Server{Handler: http.HandlerFunc(fixture.serveGateway)}
	go func() {
		defer close(fixture.httpDone)
		_ = fixture.http.Serve(gateway)
	}()
	go fixture.serveSSH()
	t.Cleanup(func() {
		if err := fixture.http.Close(); err != nil {
			t.Error("gateway fixture did not close")
		}
		if err := fixture.sshListener.Close(); err != nil {
			t.Error("SSH fixture did not close")
		}
		fixture.mu.Lock()
		fixture.listenerClosed = true
		if fixture.sshSessions == 0 {
			fixture.sessionsOnce.Do(func() { close(fixture.sessionsDone) })
		}
		fixture.mu.Unlock()
		select {
		case <-fixture.httpDone:
		case <-time.After(3 * time.Second):
			t.Error("gateway fixture did not stop")
		}
		select {
		case <-fixture.sshDone:
		case <-time.After(3 * time.Second):
			t.Error("SSH listener fixture did not stop")
		}
		select {
		case <-fixture.sessionsDone:
			fixture.mu.Lock()
			remaining := fixture.sshSessions
			fixture.mu.Unlock()
			if remaining != 0 {
				t.Error("SSH fixture sessions remain open after shutdown")
			}
		case <-time.After(3 * time.Second):
			t.Error("SSH session fixture did not stop")
		}
		clear(fixture.serverPriv)
		clear(fixture.userPublic)
	})
	return fixture
}

func (f *nativeJackGateway) begin(mode, invite string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.userPublic)
	f.mode, f.invite, f.inviteUsed = mode, invite, false
	f.enrollRequests, f.gatewayRequests = 0, 0
	f.forwarded, f.passwordAuth, f.sshAccepted, f.toolsList, f.toolsCall = nil, 0, 0, 0, 0
	f.signedEnroll, f.signedToolsList, f.signedToolsCall = false, false, false
	f.lastKID, f.invalidRequests = "", 0
}

func (f *nativeJackGateway) address() string { return f.sshListener.Addr().String() }
func (f *nativeJackGateway) port() int       { return f.gateway.Addr().(*net.TCPAddr).Port }

func (f *nativeJackGateway) stats() nativeJackGatewayStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nativeJackGatewayStats{
		enrollRequests: f.enrollRequests, gatewayRequests: f.gatewayRequests,
		toolsList: f.toolsList, toolsCall: f.toolsCall,
		forwarded: append([]string(nil), f.forwarded...), passwordAuth: f.passwordAuth, sshAccepted: f.sshAccepted,
		signedEnroll: f.signedEnroll, signedToolsList: f.signedToolsList,
		signedToolsCall: f.signedToolsCall, inviteUsed: f.inviteUsed,
		lastKID: f.lastKID, invalidRequests: f.invalidRequests,
	}
}

func (f *nativeJackGateway) serveSSH() {
	defer close(f.sshDone)
	for {
		connection, err := f.sshListener.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.listenerClosed {
			f.mu.Unlock()
			_ = connection.Close()
			return
		}
		f.sshSessions++
		f.sshAccepted++
		f.mu.Unlock()
		go f.serveSSHConnection(connection)
	}
}

func (f *nativeJackGateway) serveSSHConnection(connection net.Conn) {
	defer connection.Close()
	defer func() {
		f.mu.Lock()
		f.sshSessions--
		if f.sshSessions == 0 && f.listenerClosed {
			f.sessionsOnce.Do(func() { close(f.sessionsDone) })
		}
		f.mu.Unlock()
	}()
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if !bytes.Equal(password, []byte("native-acceptance-password")) {
			return nil, errors.New("password authentication refused")
		}
		f.mu.Lock()
		f.passwordAuth++
		f.mu.Unlock()
		return nil, nil
	}}
	config.AddHostKey(f.hostSigner)
	_, channels, requests, err := ssh.NewServerConn(connection, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "direct-tcpip" {
			_ = incoming.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if ssh.Unmarshal(incoming.ExtraData(), &target) != nil {
			_ = incoming.Reject(ssh.Prohibited, "invalid destination")
			continue
		}
		destination := net.JoinHostPort(target.Host, strconv.FormatUint(uint64(target.Port), 10))
		f.mu.Lock()
		f.forwarded = append(f.forwarded, destination)
		f.mu.Unlock()
		if target.Host != "127.0.0.1" || int(target.Port) != f.port() {
			_ = incoming.Reject(ssh.Prohibited, "destination refused")
			continue
		}
		channel, channelRequests, err := incoming.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(channelRequests)
		go f.forward(channel)
	}
}

func (f *nativeJackGateway) forward(channel ssh.Channel) {
	defer channel.Close()
	connection, err := net.DialTimeout("tcp", f.gateway.Addr().String(), 3*time.Second)
	if err != nil {
		return
	}
	defer connection.Close()
	go func() { _, _ = io.Copy(connection, channel) }()
	_, _ = io.Copy(channel, connection)
}

func (f *nativeJackGateway) serveGateway(w http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, 256<<10))
	_ = request.Body.Close()
	if err != nil || request.URL.Path != "/mcp" {
		f.rejectGateway(w)
		return
	}
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  struct {
			Name      string                     `json:"name"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.JSONRPC != "2.0" || len(envelope.ID) == 0 {
		f.rejectGateway(w)
		return
	}
	auth, err := jack.ParseRequestAuth(request.Header.Values("Jack-Auth"))
	if err != nil {
		f.rejectGateway(w)
		return
	}
	f.mu.Lock()
	f.gatewayRequests++
	mode, expectedInvite := f.mode, f.invite
	userPublic := append([]byte(nil), f.userPublic...)
	f.mu.Unlock()
	defer clear(userPublic)

	var result any
	switch envelope.Method {
	case "tools/list":
		if len(userPublic) != ed25519.PublicKeySize || !verifyNativeJackRequest(request, body, userPublic) {
			f.rejectGateway(w)
			return
		}
		f.mu.Lock()
		f.toolsList++
		f.signedToolsList = true
		f.mu.Unlock()
		result = map[string]any{"tools": []any{map[string]any{"name": "ordinary.echo", "inputSchema": map[string]any{"type": "object"}}}}
	case "tools/call":
		if envelope.Params.Name != "jack.enroll" {
			if len(userPublic) != ed25519.PublicKeySize || !verifyNativeJackRequest(request, body, userPublic) {
				f.rejectGateway(w)
				return
			}
			f.mu.Lock()
			f.toolsCall++
			f.signedToolsCall = true
			f.mu.Unlock()
			result = map[string]any{"content": []any{}, "isError": false, "structuredContent": map[string]any{"accepted": true}}
			break
		}
		var arguments struct {
			InviteKey   string `json:"invite_key"`
			InviteProof string `json:"invite_proof"`
			Name        string `json:"name"`
			PublicKey   string `json:"public_key"`
		}
		for key, target := range map[string]*string{"public_key": &arguments.PublicKey, "invite_key": &arguments.InviteKey, "invite_proof": &arguments.InviteProof, "name": &arguments.Name} {
			encoded, ok := envelope.Params.Arguments[key]
			if !ok || json.Unmarshal(encoded, target) != nil {
				f.rejectGateway(w)
				return
			}
		}
		publicKey, decodeErr := base64.RawURLEncoding.Strict().DecodeString(arguments.PublicKey)
		if decodeErr != nil || len(publicKey) != ed25519.PublicKeySize || !verifyNativeJackRequest(request, body, publicKey) || auth.Kid != jack.KeyID(publicKey) {
			clear(publicKey)
			f.rejectGateway(w)
			return
		}
		wantKey, wantProof, proofErr := jack.EnrollProof(expectedInvite, "native-owner-jack-audience", auth.Kid, arguments.Name, auth.TS)
		f.mu.Lock()
		if f.inviteUsed || proofErr != nil || arguments.InviteKey != wantKey || arguments.InviteProof != wantProof || bytes.Contains(body, []byte(expectedInvite)) {
			f.invalidRequests++
			f.mu.Unlock()
			clear(publicKey)
			f.rejectGateway(w)
			return
		}
		f.inviteUsed = true
		f.enrollRequests++
		f.signedEnroll = true
		f.lastKID = auth.Kid
		clear(f.userPublic)
		f.userPublic = append([]byte(nil), publicKey...)
		f.mu.Unlock()
		clear(publicKey)
		responseKID := auth.Kid
		if mode == "mismatched-kid" {
			responseKID = "not-the-enrolled-kid"
		}
		result = map[string]any{"content": []any{}, "isError": false, "structuredContent": map[string]any{"kid": responseKID, "name": arguments.Name, "admin": mode != "mismatched-admin"}}
	default:
		f.rejectGateway(w)
		return
	}
	responseBody, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": envelope.ID, "result": result})
	if err != nil {
		f.rejectGateway(w)
		return
	}
	timestamp := time.Now().Unix()
	serverKID := jack.KeyID(f.serverPub)
	signature := ed25519.Sign(f.serverPriv, []byte(jack.ResponseSigningString(http.StatusOK, auth.Sig, serverKID, timestamp, responseBody)))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Jack-Auth", jack.FormatResponseAuth(jack.ResponseAuth{Kid: serverKID, TS: timestamp, Sig: jack.EncodeBase64URL(signature)}))
	w.Header().Set("Content-Length", strconv.Itoa(len(responseBody)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(responseBody)
}

func verifyNativeJackRequest(request *http.Request, body []byte, publicKey []byte) bool {
	auth, err := jack.ParseRequestAuth(request.Header.Values("Jack-Auth"))
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(auth.Sig)
	if err != nil || auth.Kid != jack.KeyID(publicKey) {
		return false
	}
	message := jack.RequestSigningString(request.Method, request.URL.RequestURI(), "native-owner-jack-audience", auth.Kid, auth.TS, auth.Nonce, body)
	return ed25519.Verify(ed25519.PublicKey(publicKey), []byte(message), signature)
}

func (f *nativeJackGateway) rejectGateway(w http.ResponseWriter) {
	f.mu.Lock()
	f.invalidRequests++
	f.mu.Unlock()
	http.Error(w, "request refused", http.StatusUnauthorized)
}

type nativeJackAccessor struct {
	path   string
	client *ownerrpc.Client
	unlock *vault.OwnerUnlock
}

func (a *nativeJackAccessor) OwnerJackSSHAt(ctx context.Context, revision uint64, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	bounded, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	snapshot, err := a.client.Execute(bounded, ownerpacket.Command{Operation: "flush"})
	if err != nil || snapshot.Status.Database.Revision != revision || snapshot.Status.Database.SavedRevision != revision || snapshot.Status.Database.Pending || snapshot.Status.Database.Err != nil || snapshot.Status.Busy || snapshot.Status.Pending || snapshot.Status.Err != nil || snapshot.CipherDigest == ([32]byte{}) {
		return nil, "", nil, ownerjack.ErrDefinite
	}
	return a.unlock.AgentMCPJackSSHAt(a.path, revision, snapshot.CipherDigest, server, account)
}

func attachNativeJackHelper(t *testing.T, ctx context.Context, path string, password []byte, binding [32]byte) (*nativeJackAccessor, *ownerbackend.Remote) {
	t.Helper()
	loaded, err := vault.Load(path, password)
	if err != nil {
		t.Fatal("could not unlock helper database")
	}
	unlock, err := vault.AdoptOwnerUnlock(loaded, binding)
	if err != nil {
		t.Fatal("could not prepare helper unlock")
	}
	connection, err := ownerlocal.Dial(ctx, path)
	if err != nil {
		unlock.Close()
		t.Fatal("could not connect to local owner endpoint")
	}
	peer, err := unlock.Peer()
	if err != nil {
		connection.Close()
		unlock.Close()
		t.Fatal("could not prepare local owner peer")
	}
	client, err := ownerrpc.Attach(ctx, connection, peer)
	if err != nil {
		unlock.Close()
		t.Fatal("local owner RPC authentication failed")
	}
	remote, err := ownerbackend.NewRemote(ctx, client)
	if err != nil {
		client.Close()
		unlock.Close()
		t.Fatal("could not create attached owner backend")
	}
	return &nativeJackAccessor{path: path, client: client, unlock: unlock}, remote
}

func closeNativeJackHelper(t *testing.T, ctx context.Context, accessor *nativeJackAccessor, remote *ownerbackend.Remote) {
	t.Helper()
	if remote != nil {
		if err := remote.Close(ctx); err != nil {
			t.Error("attached owner backend did not close safely")
		}
	}
	if accessor != nil && accessor.unlock != nil {
		accessor.unlock.Close()
	}
}

func assertNativeJackDispatch(t *testing.T, stats nativeJackGatewayStats, gateway *nativeJackGateway, kid string, expectedTools int) {
	t.Helper()
	wantDestination := net.JoinHostPort("127.0.0.1", strconv.Itoa(gateway.port()))
	wantGatewayRequests := 1 + 2*expectedTools
	wantPasswordAuth := 1
	if expectedTools > 0 {
		wantPasswordAuth++
	}
	if stats.enrollRequests != 1 || stats.toolsList != expectedTools || stats.toolsCall != expectedTools || stats.gatewayRequests != wantGatewayRequests || stats.passwordAuth != wantPasswordAuth || !stats.signedEnroll || !stats.inviteUsed || stats.lastKID != kid || stats.invalidRequests != 0 || stats.signedToolsList != (expectedTools == 1) || stats.signedToolsCall != (expectedTools == 1) {
		t.Fatal("gateway did not verify the expected signed enrollment dispatch")
	}
	if len(stats.forwarded) != wantGatewayRequests {
		t.Fatal("SSH forwarding count did not match verified gateway requests")
	}
	for _, destination := range stats.forwarded {
		if destination != wantDestination {
			t.Fatal("SSH forwarded a request to an unexpected destination")
		}
	}
}

func pollNativeJackDurability(ctx context.Context, client *ownerrpc.Client, previousRevision uint64, seed, invite, serverPublic []byte) error {
	pollCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		snapshot, err := client.Execute(pollCtx, ownerpacket.Command{Operation: "snapshot"})
		if err != nil {
			return err
		}
		status := snapshot.Status
		if status.Err != nil || status.Database.Err != nil {
			return errors.New("owner RPC snapshot reported a persistence failure")
		}
		if containsNativeJackSecret(mustJSON(snapshot.Directory.RemoteMCP), seed, invite, serverPublic) {
			return errors.New("owner RPC snapshot exposed private enrollment material")
		}
		if status.Database.Revision > previousRevision+1 {
			return errors.New("owner RPC binding revision advanced unexpectedly")
		}
		if status.Database.Revision == previousRevision+1 && status.Database.SavedRevision == status.Database.Revision && !status.Database.Pending && !status.Pending && !status.Busy && len(snapshot.Directory.RemoteMCP.JackBindings) == 1 {
			return nil
		}
		select {
		case <-pollCtx.Done():
			return pollCtx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func assertNativeJackBindingMetadata(t *testing.T, metadata mcpdirectory.Metadata, accountID, serverID, sshServerID, sshAccount, audience string, port int, userKID, serverKID string) {
	t.Helper()
	if len(metadata.JackBindings) != 1 {
		t.Fatal("owner metadata did not contain exactly one Jack binding summary")
	}
	binding := metadata.JackBindings[0]
	if binding.AccountID != accountID || binding.ServerID != serverID || binding.SSHServerID != sshServerID || binding.SSHAccount != sshAccount || binding.Audience != audience || binding.Port != port || binding.UserKID != userKID || binding.ServerKID != serverKID || binding.Token == "" {
		t.Fatal("reopened Jack binding summary did not match the enrollment fixture")
	}
	encoded := mustJSON(binding)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal("could not inspect reopened Jack binding metadata")
	}
	for _, forbidden := range []string{"Seed", "ServerKey", "Generation", "Invite", "seed", "server_key", "generation", "invite"} {
		if _, exists := fields[forbidden]; exists {
			t.Fatal("Jack binding metadata contained a secret field")
		}
	}
}

func mustJSON(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

func captureNativeJackError(errorStrings *[]string, err error) {
	if err != nil {
		*errorStrings = append(*errorStrings, err.Error())
	}
}

func verifyNativeSignedEndpoints(t *testing.T, ctx context.Context, accessor *nativeJackAccessor, revision uint64, server, account string, gateway *nativeJackGateway, seed, invite, serverPublic []byte, port int, errorStrings *[]string) {
	t.Helper()
	provider := ownerjack.AttachedProvider{Accessor: accessor, Revision: revision}
	config, address, pins, err := provider.AgentSSH(ctx, server, account)
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil || config == nil || address != gateway.address() || len(pins) != 1 || !bytes.Equal(pins[0].Marshal(), gateway.hostKey.Marshal()) {
		t.Fatal("attached provider did not return the pinned SSH route")
	}
	tunnel, err := sshtunnel.Open(ctx, sshtunnel.Config{Address: address, ClientConfig: config, HostKeys: pins, Target: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), MaxOpens: 2, OpenTimeout: 10 * time.Second})
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil {
		t.Fatal("could not open the pinned SSH route")
	}
	defer tunnel.Close()
	route, err := mcpjack.NewLoopbackRoute(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), tunnel.Dial)
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil {
		t.Fatal("could not prepare signed gateway route")
	}
	signer, err := mcpjack.NewSeedSigner(seed)
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil {
		t.Fatal("could not prepare enrollment signing key")
	}
	defer signer.Close()
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:" + strconv.Itoa(port) + "/mcp", Audience: "native-owner-jack-audience", ServerKey: serverPublic, Signer: signer, Route: route, Timeout: 5 * time.Second})
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil {
		t.Fatal("could not prepare signed gateway client")
	}
	listed, err := adapter.ListTools(ctx)
	checkNativeJackError(t, err, seed, invite, serverPublic)
	captureNativeJackError(errorStrings, err)
	if err != nil || len(listed) != 1 {
		t.Fatal("signed tools/list endpoint failed")
	}
	var result struct {
		StructuredContent struct {
			Accepted bool `json:"accepted"`
		} `json:"structuredContent"`
	}
	if err := adapter.Invoke(ctx, "tools/call", map[string]any{"name": "ordinary.echo", "arguments": map[string]any{}}, &result); err != nil {
		checkNativeJackError(t, err, seed, invite, serverPublic)
		captureNativeJackError(errorStrings, err)
		t.Fatal("signed tools/call endpoint failed")
	}
	if !result.StructuredContent.Accepted {
		t.Fatal("signed tools/call response was not accepted")
	}
}

func privateForms(value []byte) [][]byte {
	if len(value) == 0 {
		return nil
	}
	return [][]byte{append([]byte(nil), value...), []byte(base64.RawURLEncoding.EncodeToString(value)), []byte(base64.StdEncoding.EncodeToString(value)), []byte(hex.EncodeToString(value))}
}

func containsNativeJackSecret(text []byte, seed, invite, serverPublic []byte) bool {
	for _, material := range [][]byte{seed, invite, serverPublic} {
		for _, form := range privateForms(material) {
			if len(form) != 0 && bytes.Contains(text, form) {
				return true
			}
		}
	}
	return false
}

func checkNativeJackError(t *testing.T, err error, seed, invite, serverPublic []byte) {
	t.Helper()
	if err != nil && containsNativeJackSecret([]byte(err.Error()), seed, invite, serverPublic) {
		t.Fatal("operation error exposed fixture secret material")
	}
}
