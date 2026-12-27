package sessioncmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/agent"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// TestVaultSessionFullProfile starts a session without any connection and
// then, through the owner channel of the real command line, attaches and
// detaches one; the test follows the channels as the bridge does.
func TestVaultSessionFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production database profile is CI-only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	gateway := jackgateway.Start(t)
	gateway.OnePage = true
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	const password = "synthetic session command password"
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
	// ssjack runs the command line and returns what it printed.
	ssjack := func(args ...string) (string, error) {
		t.Helper()
		stdout := os.Stdout
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = write
		code, err := cli.Run(ctx, append([]string{"--vault", path("db.ktav"), "--vault-password", password}, args...))
		os.Stdout = stdout
		_ = write.Close()
		out, _ := io.ReadAll(read)
		if code != 0 && err == nil {
			t.Fatalf("%v: code %d without an error", args, code)
		}
		return string(out), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := ssjack(args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}

	if _, err := ssjack("session", "list"); err == nil || !strings.Contains(err.Error(), "no running session") {
		t.Fatalf("without a session: %v", err)
	}

	unlock := startup.WithInput(ctx, startupsecret.New(password, true))
	credentials, err := agent.Load(unlock, path("db.ktav"), agent.NoSSH)
	if err != nil {
		t.Fatal(err)
	}
	code, finishErr := 0, error(nil)
	defer func() {
		credentials.Finish(&code, &finishErr)
		if finishErr != nil {
			t.Error(finishErr)
		}
	}()
	guard, encoded, err := credentials.PrepareRemoteMCPChannels(ctx, credentials.Guard(), 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	descriptors, err := mcpchannel.DecodeDescriptors(encoded)
	if err != nil || len(descriptors) != 1 || descriptors[0].Ordinal != mcpchannel.ControlOrdinal {
		t.Fatalf("%d descriptors, %v", len(descriptors), err)
	}
	control, err := mcpchannel.Connect(ctx, descriptors[0])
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

	// The connection enters the database while the session runs.
	direct := []string{"--url", "http://127.0.0.1:" + strconv.Itoa(gateway.Port) + "/mcp", "--audience", jackgateway.Audience, "--server-public", path("server.json")}
	must(append([]string{"--server", "pc", "--account", "agent", "jack", "enroll", "--invite-file", path("invite"), "--admin", "true", "--create"}, direct...)...)
	if out := must("session", "list"); !strings.Contains(out, "off pc/agent") {
		t.Fatalf("list: %q", out)
	}
	if out := must("session", "attach", "--server", "pc", "--account", "agent"); !strings.Contains(out, "pc/agent is attached") {
		t.Fatalf("attach: %q", out)
	}
	if out := must("session", "list"); !strings.Contains(out, "on  pc/agent") {
		t.Fatalf("list: %q", out)
	}
	if _, err := ssjack("session", "attach", "--server", "pc", "--account", "agent"); err == nil || !strings.Contains(err.Error(), "already attached") {
		t.Fatalf("attached twice: %v", err)
	}

	state := changes()
	if len(state.Added) != 1 || len(state.Active) != 1 || state.Added[0].Ordinal != state.Active[0] {
		t.Fatalf("after attach: %d added, active %v", len(state.Added), state.Active)
	}
	channel, err := mcpchannel.Connect(ctx, state.Added[0])
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	inventory, err := channel.Describe(ctx)
	if err != nil || !strings.Contains(string(inventory), "Synthetic echo") || !strings.Contains(string(inventory), "pc") {
		t.Fatalf("describe: %s %v", inventory, err)
	}
	var listing struct {
		Tools []struct{ Name string }
	}
	if err := json.Unmarshal(inventory, &listing); err != nil || len(listing.Tools) != 2 {
		t.Fatalf("tools: %s %v", inventory, err)
	}
	answer, err := channel.Call(ctx, listing.Tools[0].Name, []byte(`{"say":"attached"}`))
	if err != nil || !strings.Contains(string(answer), "attached") {
		t.Fatalf("call: %s %v", answer, err)
	}
	// The session masks the token of the new channel.
	snapshot, err := guard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var masked bytes.Buffer
	writer, err := outputguard.NewWriter(snapshot, &masked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("x " + state.Added[0].Token)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(masked.String(), state.Added[0].Token) {
		t.Fatal("the channel token is not masked")
	}

	// A server that does not answer is not attached.
	must("--server", "gone", "--account", "agent", "jack", "keygen", "--create", "--public-file", path("gone.json"), "--url", "http://127.0.0.1:1/mcp", "--audience", jackgateway.Audience, "--server-public", path("server.json"))
	if _, err := ssjack("session", "attach", "--server", "gone", "--account", "agent"); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("attach of a dead server: %v", err)
	}
	if out := must("session", "list"); !strings.Contains(out, "off gone/agent") {
		t.Fatalf("list: %q", out)
	}

	if out := must("session", "detach", "--server", "pc", "--account", "agent"); !strings.Contains(out, "detached") {
		t.Fatalf("detach: %q", out)
	}
	if state := changes(); len(state.Active) != 0 || len(state.Added) != 0 {
		t.Fatalf("after detach: %+v", state.Active)
	}
	if _, err := channel.Describe(ctx); err == nil {
		t.Fatal("a detached channel answered")
	}
	if _, err := ssjack("session", "detach", "--server", "pc", "--account", "agent"); err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Fatalf("detached twice: %v", err)
	}
	must("session", "attach", "--server", "pc", "--account", "agent")
}
