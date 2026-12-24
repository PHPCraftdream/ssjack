package credimport

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/memowner"
	"github.com/PHPCraftdream/ssjack/internal/credentialimport"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

type fixture struct {
	allowed []string // ids of secrets for the session
	t       *testing.T
	owner   *memowner.Owner
	dir     string
	i       *Importer
}

func newFixture(t *testing.T) *fixture {
	owner := memowner.New()
	t.Cleanup(func() { owner.Vault.Close() })
	f := &fixture{t: t, owner: owner, dir: t.TempDir()}
	f.i = NewFor(owner, func(id string) { f.allowed = append(f.allowed, id) })
	return f
}

func (f *fixture) file(name, text string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f *fixture) call(operation string, input any) (credentialimport.Output, string) {
	f.t.Helper()
	data, err := wire.Encode(input)
	if err != nil {
		f.t.Fatal(err)
	}
	reply, handled := f.i.Handle(f.t.Context(), wire.Request{Operation: operation, Data: data})
	if !handled {
		f.t.Fatalf("%s was not handled", operation)
	}
	var output credentialimport.Output
	if reply.OK {
		if err := wire.Decode(reply.Data, &output); err != nil {
			f.t.Fatal(err)
		}
	}
	return output, reply.Error
}

func (f *fixture) refuse(want, operation string, input any) {
	f.t.Helper()
	before := f.owner.Revision
	if output, failure := f.call(operation, input); !strings.Contains(failure, want) || want == "" {
		f.t.Errorf("%+v: %+v, %q; want an error with %q", input, output, failure, want)
	}
	if f.owner.Revision != before && operation != credentialimport.OpJack {
		f.t.Errorf("%+v changed the database", input)
	}
}

func TestDisabledImportIsRefused(t *testing.T) {
	var none *Importer
	for _, operation := range []string{credentialimport.OpJack, credentialimport.OpSSH, credentialimport.OpSecret} {
		if reply, handled := none.Handle(t.Context(), wire.Request{Operation: operation, Data: "{}"}); !handled || reply.OK || !strings.Contains(reply.Error, "not enabled") {
			t.Errorf("%s: %+v", operation, reply)
		}
	}
	if _, handled := none.Handle(t.Context(), wire.Request{Operation: "targets"}); handled {
		t.Error("a foreign operation was taken")
	}
}

func TestJackCredentialIsCheckedAndStored(t *testing.T) {
	f := newFixture(t)
	gateway := jackgateway.Start(t)
	address := fmt.Sprintf("http://127.0.0.1:%d/mcp", gateway.Port)
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: address, Aud: jackgateway.Audience, ServerPublicKey: gateway.ServerKey, ServerKID: jack.KeyID(gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	input := credentialimport.JackInput{Server: "pc", Account: "agent", KeyFile: f.file("credential", string(issued.CredentialBytes()))}
	f.refuse("did not accept the key", credentialimport.OpJack, input)
	if len(f.owner.Vault.RemoteMCP.Accounts) != 0 {
		t.Fatal("a refused key left an entry")
	}
	kid := issued.PublicIdentity.KID()
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: kid, PublicKey: jack.EncodeBase64URL(issued.PublicIdentity.PublicKey()), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	output, failure := f.call(credentialimport.OpJack, input)
	if failure != "" || output.Stored != "mcp-jack key for pc/agent" || !strings.Contains(output.Detail, kid) || len(f.owner.Vault.RemoteMCP.JackBindings) != 1 {
		t.Fatalf("%+v, %q", output, failure)
	}
	f.refuse("exists already", credentialimport.OpJack, input)
	input.Account = "bad name"
	f.refuse("invalid", credentialimport.OpJack, input)

	// A tunnel account may belong to another session, so it is not used here.
	key := f.file("key", keyPEM(t))
	host := hostKey(t)
	if _, failure := f.call(credentialimport.OpSSH, credentialimport.SSHInput{Server: "box", Account: "deploy", Login: "deploy", Address: "192.0.2.1:22", HostKey: host, KeyFile: key}); failure != "" {
		t.Fatal(failure)
	}
	before := gateway.Requests.Load()
	input.Account, input.SSHServer, input.SSHAccount = "tunnel", "box", "deploy"
	if output, failure := f.call(credentialimport.OpJack, input); failure != "" || !strings.Contains(output.Detail, "not checked") || gateway.Requests.Load() != before {
		t.Fatalf("tunnel: %+v, %q", output, failure)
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

func keyPEM(t *testing.T, passphrase ...string) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if len(passphrase) != 0 {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase[0]))
	} else {
		block, err = ssh.MarshalPrivateKey(private, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestSSHAccountsAreOnlyAddedAndOnlyForAgents(t *testing.T) {
	f := newFixture(t)
	const password = "synthetic imported password"
	host := hostKey(t)
	first := credentialimport.SSHInput{Server: "box", Account: "deploy", Login: "root", Address: "box.invalid:22", HostKey: host, KeyFile: f.file("key", keyPEM(t, password)), PassphraseFile: f.file("pass", password+"\r\n")}
	output, failure := f.call(credentialimport.OpSSH, first)
	parsed, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(host))
	if failure != "" || output.Stored != "SSH account box/deploy" || !strings.Contains(output.Detail, ssh.FingerprintSHA256(parsed)) {
		t.Fatalf("%+v, %q", output, failure)
	}
	second := credentialimport.SSHInput{Server: "box", Account: "backup", Login: "backup", PasswordFile: f.file("password", password+"\n")}
	if _, failure := f.call(credentialimport.OpSSH, second); failure != "" {
		t.Fatal(failure)
	}
	id, err := f.owner.Vault.ServerID("box")
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"deploy", "backup"} {
		profile, err := f.owner.Vault.AccountProfile(id, account)
		target := f.owner.Vault.Targets[profile]
		if err != nil || target.Usage != "agent" || target.Address != "box.invalid:22" || (account == "backup") != (string(target.Password) == password) || (account == "deploy") != (len(target.PrivateKey) != 0) {
			t.Fatalf("%s: usage %q, address %q, %v", account, target.Usage, target.Address, err)
		}
	}
	f.refuse("exists already", credentialimport.OpSSH, second)
	change := func(edit func(*credentialimport.SSHInput)) credentialimport.SSHInput {
		input := first
		input.Server = "other"
		edit(&input)
		return input
	}
	for want, input := range map[string]credentialimport.SSHInput{
		"leave the address and the host key out": func() credentialimport.SSHInput { i := first; i.Account = "third"; return i }(),
		"either key_file or":                     change(func(i *credentialimport.SSHInput) { i.PasswordFile = i.KeyFile }),
		"passphrase_file belongs":                change(func(i *credentialimport.SSHInput) { i.PasswordFile, i.KeyFile = i.PassphraseFile, "" }),
		"public host key":                        change(func(i *credentialimport.SSHInput) { i.HostKey = "" }),
		"wrong key passphrase":                   change(func(i *credentialimport.SSHInput) { i.PassphraseFile = f.file("wrong", "wrong") }),
		"cannot read the SSH":                    change(func(i *credentialimport.SSHInput) { i.KeyFile = filepath.Join(f.dir, "none") }),
		"refused the change":                     change(func(i *credentialimport.SSHInput) { i.Address = "no port" }),
		"passphrase_file: not a":                 change(func(i *credentialimport.SSHInput) { i.PassphraseFile = f.dir }),
	} {
		f.refuse(want, credentialimport.OpSSH, input)
	}
}

func TestSecretsAreAddedFromFiles(t *testing.T) {
	f := newFixture(t)
	const value = "synthetic secret\nof two lines"
	input := credentialimport.SecretInput{Name: "token", File: f.file("secret", value+"\n")}
	output, failure := f.call(credentialimport.OpSecret, input)
	if failure != "" || output.Stored != "global secret token" || !strings.Contains(output.Detail, "{{token}}") || string(f.owner.GlobalSecrets()["token"]) != value {
		t.Fatalf("%+v, %q", output, failure)
	}
	if len(f.allowed) != 1 || f.owner.Vault.Secrets[f.allowed[0]].Name != "token" {
		t.Errorf("the session may not use the new secret: %v", f.allowed)
	}
	f.refuse("exists already", credentialimport.OpSecret, input)
	for want, file := range map[string]string{"not a readable": f.dir, "not empty": f.file("empty", "\n"), "text file": f.file("binary", "\xff\xfe"), "too large": f.file("large", strings.Repeat("x", maxSecret+1))} {
		f.refuse(want, credentialimport.OpSecret, credentialimport.SecretInput{Name: "next", File: file})
	}
	f.refuse("no such SSH server", credentialimport.OpSecret, credentialimport.SecretInput{Name: "next", File: input.File, Server: "none"})
	if _, failure := f.call(credentialimport.OpSSH, credentialimport.SSHInput{Server: "box", Account: "a", Login: "a", Address: "box.invalid:22", HostKey: hostKey(t), PasswordFile: input.File}); failure != "" {
		t.Fatal(failure)
	}
	if output, failure := f.call(credentialimport.OpSecret, credentialimport.SecretInput{Name: "token", File: input.File, Server: "box"}); failure != "" || output.Stored != "secret token of server box" || len(f.owner.GlobalSecrets()) != 1 {
		t.Fatalf("server secret: %+v, %q", output, failure)
	}
}
