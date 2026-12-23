package credimport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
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
	"github.com/PHPCraftdream/ssjack/internal/credentialimport"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

// memoryOwner is a database in memory whose changes need the current revision.
type memoryOwner struct {
	ownertui.Backend
	vault     *vault.Vault
	linked    bool
	submitted []vault.OwnerChange
	revision  uint64
}

func (o *memoryOwner) JackProvider(uint64) ownerjack.SSHProvider { return nil }
func (o *memoryOwner) JackSignerAt(context.Context, uint64, string) (*mcpdirectory.JackSigner, error) {
	return nil, errors.New("not used")
}

type backend struct {
	*memoryOwner
	at uint64
}

func (b backend) AtRevision(revision uint64) ownertui.Backend {
	return backend{b.memoryOwner, revision}
}
func (b backend) Flush(context.Context) error { return nil }
func (b backend) Status() ownerdb.Status {
	var status ownerdb.Status
	status.Database.Revision, status.Database.SavedRevision = b.revision, b.revision
	return status
}
func (b backend) Metadata() (vault.DirectoryMetadata, error) {
	metadata := vault.DirectoryMetadata{RemoteMCP: b.vault.RemoteMCP.Metadata(), Secrets: map[string]vault.SecretBinding{}}
	for id, server := range b.vault.Servers {
		entry := vault.ServerMetadata{ID: id, Name: server.Name}
		for name := range server.Accounts {
			entry.Accounts = append(entry.Accounts, vault.AccountMetadata{Name: name, Usage: "agent"})
		}
		metadata.Servers = append(metadata.Servers, entry)
	}
	if b.linked {
		metadata.OwnerStore = &vault.OwnerStoreMetadata{}
	}
	for i, change := range b.submitted {
		metadata.Secrets[fmt.Sprint(i)] = vault.SecretBinding{Name: change.Name, ServerID: change.ServerID}
	}
	return metadata, nil
}
func (b backend) Edit(edit func(*vault.Vault) error) error {
	if b.at != b.revision {
		return errors.New("stale revision")
	}
	if err := edit(b.vault); err != nil {
		return err
	}
	b.revision++
	return nil
}
func (b backend) AddMCPJackBinding(id string, binding mcpdirectory.JackBinding) error {
	return b.Edit(func(v *vault.Vault) error { return v.AddRemoteMCPJackBinding(id, binding) })
}
func (b backend) ReplaceMCPJackBinding(string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) error {
	return errors.New("an import never replaces a key")
}
func (b backend) Submit(change vault.OwnerChange) error {
	change.Value = append([]byte(nil), change.Value...)
	return b.Edit(func(*vault.Vault) error { b.submitted = append(b.submitted, change); return nil })
}

type owner struct{ *memoryOwner }

func (o owner) Backend() ownertui.Backend { return backend{o.memoryOwner, 0} }

type fixture struct {
	t     *testing.T
	owner *memoryOwner
	dir   string
	i     *Importer
}

func newFixture(t *testing.T) *fixture {
	v := vault.NewDirectory()
	t.Cleanup(v.Close)
	v.RemoteMCP = mcpdirectory.New()
	o := &memoryOwner{vault: v, revision: 1}
	return &fixture{t: t, owner: o, dir: t.TempDir(), i: &Importer{owner: owner{o}}}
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
	before := f.owner.revision
	if output, failure := f.call(operation, input); !strings.Contains(failure, want) || want == "" {
		f.t.Errorf("%+v: %+v, %q; want an error with %q", input, output, failure, want)
	}
	if f.owner.revision != before && operation != credentialimport.OpJack {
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
	if len(f.owner.vault.RemoteMCP.Accounts) != 0 {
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
	if failure != "" || output.Stored != "mcp-jack key for pc/agent" || !strings.Contains(output.Detail, kid) || len(f.owner.vault.RemoteMCP.JackBindings) != 1 {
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
	id, err := f.owner.vault.ServerID("box")
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"deploy", "backup"} {
		profile, err := f.owner.vault.AccountProfile(id, account)
		target := f.owner.vault.Targets[profile]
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
		"leave address and host_key out": func() credentialimport.SSHInput { i := first; i.Account = "third"; return i }(),
		"either key_file or":             change(func(i *credentialimport.SSHInput) { i.PasswordFile = i.KeyFile }),
		"passphrase_file belongs":        change(func(i *credentialimport.SSHInput) { i.PasswordFile, i.KeyFile = i.PassphraseFile, "" }),
		"host_key: want":                 change(func(i *credentialimport.SSHInput) { i.HostKey = "" }),
		"wrong key passphrase":           change(func(i *credentialimport.SSHInput) { i.PassphraseFile = f.file("wrong", "wrong") }),
		"cannot read the SSH":            change(func(i *credentialimport.SSHInput) { i.KeyFile = filepath.Join(f.dir, "none") }),
		"was not stored":                 change(func(i *credentialimport.SSHInput) { i.Address = "no port" }),
		"passphrase_file: not a":         change(func(i *credentialimport.SSHInput) { i.PassphraseFile = f.dir }),
	} {
		f.refuse(want, credentialimport.OpSSH, input)
	}
}

func TestSecretsAreAddedFromFiles(t *testing.T) {
	f := newFixture(t)
	const value = "synthetic secret\nof two lines"
	input := credentialimport.SecretInput{Name: "token", File: f.file("secret", value+"\n")}
	f.refuse("linked application store", credentialimport.OpSecret, input)
	f.owner.linked = true
	output, failure := f.call(credentialimport.OpSecret, input)
	if failure != "" || output.Stored != "global secret token" || len(f.owner.submitted) != 1 {
		t.Fatalf("%+v, %q", output, failure)
	}
	if change := f.owner.submitted[0]; change.Action != "add" || string(change.Value) != value || change.ServerID != "" || change.MediaType != "text/plain" {
		t.Fatalf("change %q %q", change.Action, change.Value)
	}
	f.refuse("exists already", credentialimport.OpSecret, input)
	for want, file := range map[string]string{"not a readable": f.dir, "not empty": f.file("empty", "\n"), "text file": f.file("binary", "\xff\xfe"), "too large": f.file("large", strings.Repeat("x", maxSecret+1))} {
		f.refuse(want, credentialimport.OpSecret, credentialimport.SecretInput{Name: "next", File: file})
	}
	f.refuse("no such SSH server", credentialimport.OpSecret, credentialimport.SecretInput{Name: "next", File: input.File, Server: "none"})
	if _, failure := f.call(credentialimport.OpSSH, credentialimport.SSHInput{Server: "box", Account: "a", Login: "a", Address: "box.invalid:22", HostKey: hostKey(t), PasswordFile: input.File}); failure != "" {
		t.Fatal(failure)
	}
	if output, failure := f.call(credentialimport.OpSecret, credentialimport.SecretInput{Name: "token", File: input.File, Server: "box"}); failure != "" || output.Stored != "secret of server box: token" || f.owner.submitted[1].ServerID == "" {
		t.Fatalf("server secret: %+v, %q", output, failure)
	}
}
