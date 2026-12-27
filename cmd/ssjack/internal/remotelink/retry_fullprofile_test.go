package remotelink_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/remotelink"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// unanswered is a connection of the start whose server did not answer.
type unanswered struct{}

func (unanswered) TakeTransport() (mcp.Transport, error) { return nil, errors.New("no answer") }

// TestVaultRetryFullProfile: a connection that gave no tools at the start is
// connected again once its server answers, and spends no place before that.
func TestVaultRetryFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production database profile is CI-only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	gateway := jackgateway.Start(t)
	gateway.OnePage = true
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	const password = "synthetic retry password"
	v := vault.NewDirectory()
	defer v.Close()
	if err := vault.CreateWithRecords(ctx, path("db.ktav"), v, []byte(password)); err != nil {
		t.Fatal(err)
	}
	public, _ := json.Marshal(map[string]string{"server_public_key": jack.EncodeBase64URL(gateway.ServerKey), "server_kid": jack.KeyID(gateway.ServerKey)})
	for name, data := range map[string][]byte{"server.json": public, "invite": []byte(gateway.Invite(t))} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stdout := os.Stdout
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	os.Stdout = null
	code, err := cli.Run(ctx, []string{"--vault", path("db.ktav"), "--vault-password", password, "--server", "pc", "--account", "agent", "jack", "enroll",
		"--invite-file", path("invite"), "--admin", "true", "--create", "--url", "http://127.0.0.1:" + strconv.Itoa(gateway.Port) + "/mcp",
		"--audience", jackgateway.Audience, "--server-public", path("server.json")})
	os.Stdout = stdout
	if code != 0 || err != nil {
		t.Fatalf("enroll: %d %v", code, err)
	}

	manager, err := ownerdb.Open(ctx, path("db.ktav"), []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Close(context.Background()) }()
	metadata, _, _, err := manager.MetadataSnapshot()
	if err != nil || len(metadata.RemoteMCP.Accounts) != 1 {
		t.Fatalf("accounts: %v", err)
	}
	server, account := metadata.RemoteMCP.Servers[0], metadata.RemoteMCP.Accounts[0]
	binding := mcpdirectory.Binding{ServerID: server.ID, AccountID: account.ID, ServerRevision: server.Revision, AccountRevision: account.Revision}
	guard, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := mcpbridge.Open(ctx, []mcpbridge.UpstreamHandle{unanswered{}}, guard, func(context.Context) error { return nil }, []mcpdirectory.Binding{binding})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bridge.Close(context.Background()) }()
	if bridge.Unreached(0) {
		t.Fatal("unreached before it was asked")
	}
	if _, err := (remotelink.ChannelHandler{Bridge: bridge, Ordinal: 0}).Describe(ctx); err == nil || !bridge.Unreached(0) {
		t.Fatalf("describe: %v, unreached %v", err, bridge.Unreached(0))
	}

	delay := remotelink.RetryDelay
	remotelink.RetryDelay = 100 * time.Millisecond
	defer func() { remotelink.RetryDelay = delay }()
	gateway.Down.Store(true)
	live := remotelink.NewConnections(ctx, mcpdirectory.NoSSH, manager, bridge, []mcpdirectory.Binding{binding})
	channels, err := live.OpenControl(ctx, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := live.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	control, err := mcpchannel.Connect(ctx, channels.Descriptors()[0])
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	var seen uint64
	changes := func() mcpchannel.Changes {
		t.Helper()
		input, _ := json.Marshal(mcpchannel.ChangesInput{Seen: seen})
		data, err := control.Call(ctx, mcpchannel.ChangesTool, input)
		if err != nil {
			t.Fatal(err)
		}
		var state mcpchannel.Changes
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatal(err)
		}
		seen = state.Generation
		return state
	}

	// Several rounds against a server that is down leave the place as it was.
	time.Sleep(2 * time.Second)
	if bridge.Namespace(1) != "" {
		t.Fatal("a place was spent on a server that is down")
	}
	gateway.Down.Store(false)
	var state mcpchannel.Changes
	for deadline := time.Now().Add(2 * time.Minute); len(state.Added) == 0; state = changes() {
		if time.Now().After(deadline) {
			t.Fatal("the server that came back was not connected")
		}
	}
	if len(state.Active) != 1 || state.Active[0] != 1 || bridge.Namespace(1) != "pc_" {
		t.Fatalf("after the return: active %v, prefix %q", state.Active, bridge.Namespace(1))
	}
	channel, err := mcpchannel.Connect(ctx, state.Added[0])
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	if inventory, err := channel.Describe(ctx); err != nil || !strings.Contains(string(inventory), "Synthetic echo") {
		t.Fatalf("describe after the return: %s %v", inventory, err)
	}
}
