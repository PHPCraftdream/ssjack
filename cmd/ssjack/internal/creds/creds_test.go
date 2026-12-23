package creds

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/memowner"
)

type fixture struct {
	t      *testing.T
	owner  *memowner.Owner
	dir    string
	typed  []string // answers of the hidden prompt
	answer string   // answer of the visible prompt
	notes  bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, owner: memowner.New(), dir: t.TempDir()}
	t.Cleanup(func() { f.owner.Vault.Close() })
	return f
}

func (f *fixture) path(name string) string { return filepath.Join(f.dir, name) }
func (f *fixture) file(name, text string) string {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return f.path(name)
}
func (f *fixture) read(name string) string {
	f.t.Helper()
	info, err := os.Stat(f.path(name))
	if err != nil {
		f.t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		f.t.Errorf("%s has mode %v", name, info.Mode())
	}
	data, err := os.ReadFile(f.path(name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *fixture) try(line string, more ...string) (string, error) {
	r, err := parse(append(strings.Fields(line), more...), "", "")
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	c := &command{ctx: f.t.Context(), owner: f.owner, request: r, out: &out, notes: &f.notes,
		hidden: func(string) ([]byte, error) {
			if len(f.typed) == 0 {
				return nil, fmt.Errorf("unexpected question")
			}
			value := f.typed[0]
			f.typed = f.typed[1:]
			return []byte(value), nil
		},
		visible: func(string, bool) ([]byte, error) { return []byte(f.answer), nil }}
	err = c.run()
	return out.String(), err
}

func (f *fixture) run(line string, more ...string) string {
	f.t.Helper()
	out, err := f.try(line, more...)
	if err != nil {
		f.t.Fatalf("%s: %v", line, err)
	}
	return out
}

func (f *fixture) refuse(want, line string, more ...string) {
	f.t.Helper()
	before := f.owner.Revision
	if out, err := f.try(line, more...); err == nil || !strings.Contains(err.Error(), want) || out != "" || f.owner.Revision != before {
		f.t.Errorf("%s: %q, %v; want an error with %q and no change", line, out, err, want)
	}
}

func hostKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(key))
}

func TestSecretsMakeTheRoundTrip(t *testing.T) {
	f := newFixture(t)
	f.typed = []string{"typed value"}
	if out := f.run("set secret --name TOKEN"); out != "Stored global secret TOKEN. Write {{TOKEN}} where an agent has to use it.\n" {
		t.Errorf("output %q", out)
	}
	f.run("export secret --name TOKEN --plaintext --to", f.path("token"))
	if f.read("token") != "typed value" || !strings.Contains(f.notes.String(), "WARNING: the file is not encrypted") {
		t.Errorf("exported %q, notes %q", f.read("token"), f.notes.String())
	}
	f.refuse("--to: want a new file", "export secret --name TOKEN --plaintext --to", f.path("token"))
	f.refuse("add --plaintext", "export secret --name TOKEN --to", f.path("other"))
	f.refuse("add --replace", "import secret --name TOKEN --file", f.file("new", "new value\n"))
	f.refuse("no such credential", "import secret --name OTHER --replace --file", f.path("new"))
	f.run("import secret --name TOKEN --replace --file", f.path("new"))
	if got := string(f.owner.Vault.UsableSecrets("")["TOKEN"]); got != "new value" {
		t.Errorf("after the import: %q", got)
	}
	f.typed = []string{"abc"}
	f.refuse("4 to 16384 bytes", "set secret --name SHORT")
	f.refuse("no such SSH server", "import secret --name X --server none --file", f.path("new"))
	f.answer = "no"
	f.refuse("nothing was deleted", "delete secret --name TOKEN")
	f.answer = "DELETE"
	f.run("delete secret --name TOKEN")
	f.refuse("no such credential", "delete secret --name TOKEN --yes")
}

func TestSSHAccountsMakeTheRoundTrip(t *testing.T) {
	f := newFixture(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("source passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	f.file("key", string(pem.EncodeToMemory(block)))
	f.file("host.pub", hostKey(t))
	f.typed = []string{"source passphrase"} // asked only because the key needs it
	out := f.run("import ssh --server box --account main --login root --address box.invalid:22 --usage agent --host-key-file", f.path("host.pub"), "--key-file", f.path("key"))
	if !strings.Contains(out, "Stored ssh box/main. Host key SHA256:") {
		t.Errorf("output %q", out)
	}
	f.typed = []string{"typed password"}
	f.run("set ssh --server box --account second --login deploy")
	f.refuse("already", "set ssh --server box --account second --login deploy")
	f.typed = []string{"x", "y"}
	f.refuse("leave the address", "set ssh --server box --account third --login a --address other:22")
	f.refuse("host key line", "set ssh --server new --account a --login a --address new:22")
	f.refuse("either --key-file or --password-file", "import ssh --server box --account x --login a")

	f.typed = []string{"exported passphrase", "exported passphrase"}
	f.run("export ssh --server box --account main --to", f.path("protected"))
	key, err := ssh.ParseRawPrivateKeyWithPassphrase([]byte(f.read("protected")), []byte("exported passphrase"))
	if err != nil || !private.Equal(*key.(*ed25519.PrivateKey)) {
		t.Errorf("protected export: %v", err)
	}
	f.typed = []string{"one", "two"}
	f.refuse("differ", "export ssh --server box --account main --to", f.path("never"))
	f.run("export ssh --server box --account main --plaintext --to", f.path("plain"))
	if key, err := ssh.ParseRawPrivateKey([]byte(f.read("plain"))); err != nil || !private.Equal(*key.(*ed25519.PrivateKey)) {
		t.Errorf("plain export: %v", err)
	}
	f.run("export ssh --server box --account second --plaintext --to", f.path("password"))
	if f.read("password") != "typed password" {
		t.Errorf("password export %q", f.read("password"))
	}
	// A password replaces the key; login and usage stay.
	f.run("import ssh --server box --account main --replace --password-file", f.path("password"))
	id, _ := f.owner.Vault.ServerID("box")
	profile, _ := f.owner.Vault.AccountProfile(id, "main")
	if target := f.owner.Vault.Targets[profile]; string(target.Password) != "typed password" || len(target.PrivateKey) != 0 || target.User != "root" || target.Usage != "agent" {
		t.Errorf("replaced account: user %q usage %q", target.User, target.Usage)
	}

	f.run("import secret --name LOCAL --server box --file", f.path("password"))
	list := f.run("list")
	for _, want := range []string{"box/main", "password for root@box.invalid:22, usage agent", "LOCAL", "server box"} {
		if !strings.Contains(list, want) {
			t.Errorf("list has no %q:\n%s", want, list)
		}
	}
	if strings.Contains(list, "typed password") {
		t.Error("the list shows a value")
	}
	f.run("delete ssh --server box --account second --yes")
	f.refuse("has secrets of its own", "delete ssh --server box --account main --yes")
	f.run("delete secret --name LOCAL --server box --yes")
	f.run("delete ssh --server box --account main --yes")
	if v := f.owner.Vault; len(v.Servers)+len(v.Targets)+len(v.Secrets)+len(v.SecretValues) != 0 {
		t.Error("the deleted server left records")
	}
	if out := f.run("list"); out != "" {
		t.Errorf("empty list %q", out)
	}
}

func TestJackKeysMakeTheRoundTrip(t *testing.T) {
	f := newFixture(t)
	gateway := jackgateway.Start(t)
	address := fmt.Sprintf("http://127.0.0.1:%d/mcp", gateway.Port)
	issue := func(name string) string {
		issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: address, Aud: jackgateway.Audience, ServerPublicKey: gateway.ServerKey, ServerKID: jack.KeyID(gateway.ServerKey)}, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
			e.PutKey(jackserver.RegistryEntry{Kid: issued.PublicIdentity.KID(), PublicKey: jack.EncodeBase64URL(issued.PublicIdentity.PublicKey()), Name: name})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.file(name, string(issued.CredentialBytes()))
		return issued.PublicIdentity.KID()
	}
	first, second := issue("first"), issue("second")
	if out := f.run("import jack --server pc --account agent --key-file", f.path("first")); !strings.Contains(out, "accepted the key "+first) {
		t.Errorf("output %q", out)
	}
	f.run("export jack --server pc --account agent --plaintext --to", f.path("exported"))
	if f.read("exported") != f.read("first") {
		t.Error("the exported credential differs from the imported one")
	}
	f.refuse("already", "import jack --server pc --account agent --key-file", f.path("second"))
	if out := f.run("import jack --server pc --account agent --replace --key-file", f.path("second")); !strings.Contains(out, second) {
		t.Errorf("replacement %q", out)
	}
	if list := f.run("list"); !strings.Contains(list, "key "+second+" at "+address) {
		t.Errorf("list %q", list)
	}
	f.refuse("with the kind jack", "delete mcp --server pc --account agent --yes")
	f.run("delete jack --server pc --account agent --yes")
	if r := f.owner.Vault.RemoteMCP; len(r.JackBindings)+len(r.Accounts) != 0 {
		t.Error("the deleted key left an entry")
	}
	// The exported file works again.
	f.run("import jack --server pc --account agent --key-file", f.path("exported"))
	f.refuse("ssjack jack enroll", "set jack --server pc --account agent")
}

func TestTunnelAccountCannotBeDeletedWhileInUse(t *testing.T) {
	f := newFixture(t)
	gateway := jackgateway.Start(t)
	f.file("host.pub", string(ssh.MarshalAuthorizedKey(gateway.HostKey)))
	f.file("password", jackgateway.Password)
	f.run("import ssh --server box --account main --login a --usage agent --address "+gateway.Address+" --host-key-file", f.path("host.pub"), "--password-file", f.path("password"))
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: fmt.Sprintf("http://127.0.0.1:%d/mcp", gateway.Port), Aud: jackgateway.Audience, ServerPublicKey: gateway.ServerKey, ServerKID: jack.KeyID(gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := "import jack --server pc --account agent --ssh-server box --ssh-account main --key-file"
	// The owner's import is checked through the tunnel.
	if _, err := f.try(line, f.file("credential", string(issued.CredentialBytes()))); err == nil || !strings.Contains(err.Error(), "did not accept the key") {
		t.Fatalf("an unknown key: %v", err)
	}
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: issued.PublicIdentity.KID(), PublicKey: jack.EncodeBase64URL(issued.PublicIdentity.PublicKey()), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.run(line, f.path("credential"))
	f.refuse("as its tunnel", "delete ssh --server box --account main --yes")
	f.run("delete jack --server pc --account agent --yes")
	f.run("delete ssh --server box --account main --yes")
}

func TestOtherMCPAccountsMakeTheRoundTrip(t *testing.T) {
	f := newFixture(t)
	f.typed = []string{"typed-token"}
	f.refuse("https address", "set mcp --server docs --account main --auth bearer")
	f.typed = []string{"typed-token"}
	f.run("set mcp --server docs --account main --auth bearer --url https://docs.invalid/mcp")
	f.run("export mcp --server docs --account main --plaintext --to", f.path("token"))
	if f.read("token") != "typed-token" {
		t.Errorf("exported %q", f.read("token"))
	}
	f.run("import mcp --server docs --account main --replace --auth basic --login user --file", f.file("password", "a password\n"))
	for _, account := range f.owner.Vault.RemoteMCP.Accounts {
		if account.Auth.Kind != "basic" || account.Auth.Username != "user" || string(account.Auth.Secret) != "a password" || !account.Enabled {
			t.Errorf("replaced account %q %q", account.Auth.Kind, account.Auth.Username)
		}
	}
	if list := f.run("list"); list != "mcp  docs/main  basic\n" {
		t.Errorf("list %q", list)
	}
	f.run("delete mcp --server docs --account main --yes")
	if len(f.owner.Vault.RemoteMCP.Accounts) != 0 {
		t.Error("the account is still there")
	}
}

func TestArguments(t *testing.T) {
	for _, line := range []string{"", "nothing", "list extra", "set", "set thing", "show ssh", "set ssh --server a --account b extra", "set ssh --server a --server b --account c",
		"set ssh --server a --account b --replace=true", "set secret --name a --account b", "set secret --name a --value x", "delete ssh --server a --account b --to c",
		"export secret --name a --to", "import secret --name a --key-file x"} {
		if _, err := parse(strings.Fields(line), "", ""); err != ErrArguments {
			t.Errorf("%q: %v", line, err)
		}
	}
	for want, line := range map[string]string{"--server: a name": "set ssh --account b", "--name: a name": "set secret", "--to FILE": "export ssh --server a --account b", "--file FILE": "import secret --name a", "--key-file FILE": "import jack --server a --account b"} {
		if _, err := parse(strings.Fields(line), "", ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", line, err, want)
		}
	}
	if r, err := parse([]string{"delete", "ssh"}, "box", "main"); err != nil || r.ref != (Ref{Kind: SSH, Server: "box", Account: "main"}) {
		t.Errorf("global selectors: %+v, %v", r.ref, err)
	}
	if _, err := parse([]string{"delete", "ssh", "--server", "other"}, "box", "main"); err != ErrArguments {
		t.Errorf("two servers: %v", err)
	}
	flags := flag.NewFlagSet("ssjack", flag.ContinueOnError)
	flags.String("mode", "", "")
	_ = flags.Parse([]string{"--mode", "full"})
	if _, err := Run(t.Context(), flags, "", "", "", []string{"list"}); err != ErrArguments {
		t.Errorf("a foreign global option: %v", err)
	}
}
