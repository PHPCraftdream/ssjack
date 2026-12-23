package jackcmd_test

import (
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
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// TestVaultJackCommandFullProfile runs the real command line on an encrypted
// database: alone, and while another process part owns the database.
func TestVaultJackCommandFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production database profile is CI-only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	gateway := jackgateway.Start(t)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	const password = "synthetic jack command password"
	v := vault.NewDirectory()
	defer v.Close()
	if _, err := v.AddServer("box", "deploy", vault.Target{Address: gateway.Address, User: "deploy", Password: []byte(jackgateway.Password),
		HostKeys: []string{string(ssh.MarshalAuthorizedKey(gateway.HostKey))}, Usage: "agent"}); err != nil {
		t.Fatal(err)
	}
	if err := vault.CreateWithRecords(ctx, path("db.ktav"), v, []byte(password)); err != nil {
		t.Fatal(err)
	}
	public, _ := json.Marshal(map[string]string{"server_public_key": jack.EncodeBase64URL(gateway.ServerKey), "server_kid": jack.KeyID(gateway.ServerKey)})
	for name, data := range map[string][]byte{"server.json": public, "invite": []byte(gateway.Invite(t))} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		stdout := os.Stdout
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = write
		code, err := cli.Run(ctx, append([]string{"--vault", path("db.ktav"), "--vault-password", password, "--server", "pc", "--account", "root", "jack"}, args...))
		os.Stdout = stdout
		_ = write.Close()
		out, _ := io.ReadAll(read)
		if code != 0 || err != nil {
			t.Fatalf("%s: code=%d err=%v", args[0], code, err)
		}
		return string(out)
	}
	connection := []string{"--ssh-server", "box", "--ssh-account", "deploy", "--port", strconv.Itoa(gateway.Port), "--audience", jackgateway.Audience, "--server-public", path("server.json")}
	enrolled := run(append([]string{"enroll", "--invite-file", path("invite"), "--admin", "true", "--create"}, connection...)...)

	owner, err := ownercontrol.Open(ctx, path("db.ktav"), []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	kid := gateway.State.View().Keys[0].Kid
	if who := run("whoami"); !strings.Contains(enrolled, kid) || !strings.Contains(who, kid) {
		t.Fatalf("enrolled %s, whoami %s, want %s", enrolled, who, kid)
	}
	rotated := run("key-rotate")
	keys := gateway.State.View().Keys
	if len(keys) != 1 || keys[0].Kid == kid || !strings.Contains(rotated, keys[0].Kid) || !strings.Contains(run("user-list"), keys[0].Kid) {
		t.Fatalf("rotation: %s, %+v", rotated, keys)
	}
	// The same key without SSH, stored through the process that owns the database.
	run("keygen", "--public-file", path("direct.json"), "--replace", "--url", "http://127.0.0.1:"+strconv.Itoa(gateway.Port)+"/mcp")
	key, err := os.ReadFile(path("direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := userkey.ImportServerPublicEnvelope(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: identity.KID(), PublicKey: jack.EncodeBase64URL(identity.PublicKey()), Name: "direct"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if who := run("whoami"); !strings.Contains(who, `"direct"`) {
		t.Fatalf("direct whoami: %s", who)
	}
}
