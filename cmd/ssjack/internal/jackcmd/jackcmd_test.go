package jackcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/help"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownermcp"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// memoryOwner keeps the database in memory. Every change needs the revision
// its caller has read, as in the real backends.
type memoryOwner struct {
	ownertui.Backend
	vault     *vault.Vault
	revision  uint64
	failSaves *int  // changes that are refused
	deafSaves *bool // changes that take effect but report an error
}

type testOwner struct{ *memoryOwner }

func (o testOwner) Backend() ownertui.Backend { return o.memoryOwner }
func (o testOwner) JackProvider(uint64) ownerjack.SSHProvider {
	return provider{o.vault}
}
func (o testOwner) JackSignerAt(_ context.Context, revision uint64, accountID string) (*mcpdirectory.JackSigner, error) {
	if revision != o.revision {
		return nil, errors.New("another revision")
	}
	binding, err := o.vault.RemoteMCP.JackBindingCopy(accountID)
	if err != nil {
		return nil, err
	}
	return mcpdirectory.NewJackSigner(binding)
}

func (o testOwner) ExportCredentialAt(_ context.Context, revision uint64, selected vault.CredentialID) (vault.ExportedCredential, error) {
	if revision != o.revision {
		return vault.ExportedCredential{}, errors.New("another revision")
	}
	return o.vault.ExportCredential(selected)
}

type provider struct{ vault *vault.Vault }

func (p provider) AgentSSH(_ context.Context, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	profile, err := p.vault.AccountProfile(server, account)
	if err != nil {
		return nil, "", nil, err
	}
	target := p.vault.Targets[profile]
	config, err := target.ClientConfig()
	if err != nil {
		return nil, "", nil, err
	}
	pin, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.HostKeys[0]))
	return config, target.Address, []ssh.PublicKey{pin}, err
}

func (o *memoryOwner) AtRevision(revision uint64) ownertui.Backend {
	return &scopedOwner{memoryOwner: o, at: revision}
}
func (o *memoryOwner) Flush(context.Context) error { return nil }
func (o *memoryOwner) Status() ownerdb.Status {
	var status ownerdb.Status
	status.Database.Revision, status.Database.SavedRevision = o.revision, o.revision
	return status
}
func (o *memoryOwner) Metadata() (vault.DirectoryMetadata, error) {
	metadata := vault.DirectoryMetadata{RemoteMCP: o.vault.RemoteMCP.Metadata(), Secrets: o.vault.Secrets}
	for id, server := range o.vault.Servers {
		entry := vault.ServerMetadata{ID: id, Name: server.Name}
		for name, profile := range server.Accounts {
			entry.Accounts = append(entry.Accounts, vault.AccountMetadata{Name: name, Usage: o.vault.Targets[profile].Usage})
		}
		metadata.Servers = append(metadata.Servers, entry)
	}
	return metadata, nil
}

type scopedOwner struct {
	*memoryOwner
	at uint64
}

func (o *scopedOwner) Edit(edit func(*vault.Vault) error) error {
	if o.at != o.revision {
		return errors.New("stale revision")
	}
	if o.failSaves != nil && *o.failSaves > 0 {
		*o.failSaves--
		return errors.New("synthetic save failure")
	}
	if err := edit(o.vault); err != nil {
		return err
	}
	o.revision++
	if o.deafSaves != nil && *o.deafSaves {
		return errors.New("synthetic lost confirmation")
	}
	return nil
}
func (o *scopedOwner) AddMCPJackBinding(id string, binding mcpdirectory.JackBinding) error {
	return o.Edit(func(v *vault.Vault) error { return v.AddRemoteMCPJackBinding(id, binding) })
}
func (o *scopedOwner) ReplaceMCPJackBinding(id string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	return o.Edit(func(v *vault.Vault) error { return v.ReplaceRemoteMCPJackBinding(id, token, binding) })
}

type fixture struct {
	t       *testing.T
	gateway *jackgateway.Gateway
	owner   *memoryOwner
	dir     string
	notes   bytes.Buffer
}

// privateDir suits the key commands of mcp-jack: they need a folder of the
// owner alone and no links in its path.
func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(dir, 0o700)
	}
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, gateway: jackgateway.Start(t), dir: privateDir(t)}
	v := vault.NewDirectory()
	t.Cleanup(v.Close)
	v.RemoteMCP = mcpdirectory.New()
	for name, usage := range map[string]string{"box": "agent", "human-only": "human"} {
		if _, err := v.AddServer(name, "deploy", vault.Target{Address: f.gateway.Address, User: "deploy", Password: []byte(jackgateway.Password),
			HostKeys: []string{string(ssh.MarshalAuthorizedKey(f.gateway.HostKey))}, Usage: usage}); err != nil {
			t.Fatal(err)
		}
	}
	f.owner = &memoryOwner{vault: v, revision: 1}
	public, _ := json.Marshal(map[string]string{"server_public_key": jack.EncodeBase64URL(f.gateway.ServerKey), "server_kid": jack.KeyID(f.gateway.ServerKey)})
	f.write("server.json", public)
	return f
}

func (f *fixture) path(name string) string { return filepath.Join(f.dir, name) }
func (f *fixture) write(name string, data []byte) string {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return f.path(name)
}

// route are the options that describe the server.
func (f *fixture) route() []string {
	return []string{"--ssh-server", "box", "--ssh-account", "deploy", "--port", itoa(f.gateway.Port), "--audience", jackgateway.Audience, "--server-public", f.path("server.json")}
}

func itoa(n int) string { data, _ := json.Marshal(n); return string(data) }

// try runs one command for an account of the server "pc".
func (f *fixture) try(account string, args ...string) (map[string]any, string, error) {
	f.t.Helper()
	r, err := parse(args, "pc", account)
	if err != nil {
		return nil, "", err
	}
	var out bytes.Buffer
	s := &session{ctx: f.t.Context(), owner: testOwner{f.owner}, request: r, out: &out, notes: &f.notes}
	err = s.run()
	var result map[string]any
	_ = json.Unmarshal(out.Bytes(), &result)
	return result, out.String(), err
}

func (f *fixture) run(account string, args ...string) map[string]any {
	f.t.Helper()
	result, _, err := f.try(account, args...)
	if err != nil {
		f.t.Fatalf("%v: %v", args[0], err)
	}
	return result
}

func (f *fixture) refuse(want, account string, args ...string) {
	f.t.Helper()
	if _, out, err := f.try(account, args...); err == nil || !strings.Contains(err.Error(), want) || out != "" {
		f.t.Errorf("%v: err=%v out=%q, want an error with %q", args, err, out, want)
	}
}

func (f *fixture) enrollAdmin(account string) string {
	f.t.Helper()
	invite := f.write("invite-"+account, []byte(f.gateway.Invite(f.t)+"\n"))
	result := f.run(account, append([]string{"enroll", "--invite-file", invite, "--admin", "true", "--create"}, f.route()...)...)
	if result["admin"] != true || result["name"] != account {
		f.t.Fatalf("enrollment: %v", result)
	}
	return result["kid"].(string)
}

func (f *fixture) registered(kid string) (jackserver.RegistryEntry, bool) {
	return f.gateway.State.Lookup(kid)
}

func (f *fixture) stored(account string) string {
	metadata, _ := f.owner.Metadata()
	d := directory{metadata, f.owner.revision}
	a, err := d.account("pc", account)
	if err != nil {
		return ""
	}
	b, _ := d.binding(a.ID)
	return b.UserKID
}

func TestEnrolledAdministratorManagesUsersAndInvites(t *testing.T) {
	f := newFixture(t)
	admin := f.enrollAdmin("root")
	if who := f.run("root", "whoami"); who["kid"] != admin || who["admin"] != true || f.stored("root") != admin {
		t.Fatalf("whoami: %v", who)
	}

	// An invite made here enrolls a second account of the same database.
	created := f.run("root", "invite-create", "--invite-file", f.path("agent.invite"), "--admin", "false", "--ttl-seconds", "600", "--key-ttl-seconds", "3600")
	code, err := os.ReadFile(f.path("agent.invite"))
	if err != nil || len(code) != 43 || strings.Contains(created["invite_id"].(string), string(code)) || len(created) != 2 {
		t.Fatalf("invite: %v, %d bytes, %v", created, len(code), err)
	}
	if _, list, err := f.try("root", "invite-list"); err != nil || !strings.Contains(list, created["invite_id"].(string)) || strings.Contains(list, string(code)) {
		t.Fatalf("invite-list: %s, %v", list, err)
	}
	agent := f.run("agent", append([]string{"enroll", "--invite-file", f.path("agent.invite"), "--admin", "false", "--create"}, f.route()...)...)["kid"].(string)
	if entry, ok := f.registered(agent); !ok || entry.Admin || entry.NotAfter == nil {
		t.Fatalf("agent entry: %+v, %v", entry, ok)
	}
	if _, used, err := f.try("root", "invite-list-used"); err != nil || !strings.Contains(used, agent) {
		t.Fatalf("invite-list-used: %s, %v", used, err)
	}
	if _, users, err := f.try("root", "user-list"); err != nil || !strings.Contains(users, admin) || !strings.Contains(users, agent) {
		t.Fatalf("user-list: %s, %v", users, err)
	}
	if user := f.run("root", "user-get", "--kid", agent); user["name"] != "agent" {
		t.Fatalf("user-get: %v", user)
	}

	f.refuse("refused the request", "agent", "user-list")
	if user := f.run("root", "user-set-admin", "--kid", agent, "--admin", "true"); user["admin"] != true {
		t.Fatalf("user-set-admin: %v", user)
	}
	f.run("agent", "user-list")
	f.refuse("another administrator key", "agent", "user-revoke", "--kid", agent)
	f.run("root", "user-revoke", "--kid", agent)
	f.refuse("did not accept the key", "agent", "whoami")

	spare := f.run("root", "invite-create", "--invite-file", f.path("spare.invite"), "--admin", "false")["invite_id"].(string)
	f.run("root", "invite-revoke", "--invite-id", spare)
	f.refuse("refused the request", "root", "invite-revoke", "--invite-id", spare)
}

func TestGeneratedKeyWorksOnceTheServerKnowsIt(t *testing.T) {
	f := newFixture(t)
	f.enrollAdmin("root")
	kid := f.run("late", append([]string{"keygen", "--public-file", f.path("late.ktav"), "--create"}, f.route()...)...)["kid"].(string)
	f.refuse("did not accept the key", "late", "whoami")
	if result := f.run("root", "user-create", "--public", f.path("late.ktav"), "--name", "late", "--admin", "false", "--not-before", "1"); result["kid"] != kid {
		t.Fatalf("user-create: %v, want %s", result, kid)
	}
	if who := f.run("late", "whoami"); who["kid"] != kid || who["not_before"] != float64(1) {
		t.Fatalf("whoami: %v", who)
	}
	f.run("late", "public", "--public-file", f.path("again.ktav"))
	f.run("late", "public", "--public-file", f.path("again.json"))
	first, _ := os.ReadFile(f.path("late.ktav"))
	again, _ := os.ReadFile(f.path("again.ktav"))
	// The Ktav file reads back as the very bytes the SDK writes.
	plain := mustRead(t, f.path("again.json"))
	if !bytes.Equal(first, again) || bytes.HasPrefix(first, []byte("{")) || !bytes.Equal(asJSON(first), plain) || bytes.Contains(plain, []byte(`"d"`)) {
		t.Fatalf("public files: %s, %s", first, again)
	}
}

func TestEveryKeyFormatIsImported(t *testing.T) {
	f := newFixture(t)
	register := func(name string, public []byte) {
		t.Helper()
		if err := f.gateway.State.Update(func(e *jackserver.StateEdit) error {
			e.PutKey(jackserver.RegistryEntry{Kid: jack.KeyID(public), PublicKey: jack.EncodeBase64URL(public), Name: name, Admin: name == "sealed"})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	if code := commands.Run(t.Context(), []string{"keygen", "user", "--secret", f.path("raw.seed"), "--public", f.path("raw.json")}, commands.Options{}); code != 0 {
		t.Fatal("keygen failed")
	}
	seed, err := os.ReadFile(f.path("raw.seed"))
	if err != nil {
		t.Fatal(err)
	}
	register("raw", ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if result := f.run("raw", append([]string{"import", "--key-file", f.path("raw.seed"), "--create"}, f.route()...)...); result["name"] != "raw" || result["admin"] != false {
		t.Fatalf("raw seed: %v", result)
	}
	if !strings.Contains(f.notes.String(), "unencrypted") {
		t.Error("no warning about the plaintext key file")
	}

	// A credential carries the server too; its inner document is an envelope.
	issue := func(endpoint string) []byte {
		t.Helper()
		issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: endpoint, Aud: jackgateway.Audience,
			ServerPublicKey: f.gateway.ServerKey, ServerKID: jack.KeyID(f.gateway.ServerKey)}, bytes.NewReader(bytes.Repeat([]byte(endpoint[len(endpoint)-5:]), 32)))
		if err != nil {
			t.Fatal(err)
		}
		register("sealed", issued.PublicIdentity.PublicKey())
		return issued.CredentialBytes()
	}
	document := issue((mcpdirectory.JackBinding{Port: f.gateway.Port}).Endpoint())
	credential := f.write("credential.json", document)
	ssh := f.route()[:4]
	if result := f.run("sealed", append([]string{"import", "--key-file", credential, "--create"}, ssh...)...); result["name"] != "sealed" || result["admin"] != true {
		t.Fatalf("credential: %v", result)
	}
	f.run("sealed", "whoami")
	written, err := asKtav(document)
	if err != nil || bytes.HasPrefix(written, []byte("{")) {
		t.Fatalf("credential in Ktav: %v", err)
	}
	f.run("in-ktav", append([]string{"import", "--key-file", f.write("credential.ktav", written), "--create"}, ssh...)...)
	if f.stored("in-ktav") != f.stored("sealed") {
		t.Error("the Ktav credential gave another key")
	}
	public, _ := json.Marshal(map[string]string{"server_public_key": jack.EncodeBase64URL(f.gateway.ServerKey), "server_kid": jack.KeyID(f.gateway.ServerKey)})
	if written, err = asKtav(public); err != nil {
		t.Fatal(err)
	}
	if key, err := serverPublic(f.write("server.ktav", written)); err != nil || !bytes.Equal(key, f.gateway.ServerKey) {
		t.Fatalf("server public in Ktav: %v", err)
	}
	f.refuse("already contains", "other", append([]string{"import", "--key-file", credential, "--create"}, f.route()...)...)

	var inner struct {
		Key string `json:"client_key"`
	}
	if err := json.Unmarshal(document, &inner); err != nil {
		t.Fatal(err)
	}
	f.run("envelope", append([]string{"import", "--key-file", f.write("envelope.json", []byte(inner.Key)), "--create"}, f.route()...)...)
	if f.stored("envelope") != f.stored("sealed") {
		t.Error("the envelope of the credential gave another key")
	}

	f.refuse("through SSH", "far", append([]string{"import", "--key-file", f.write("far.json", issue("https://gateway.invalid/mcp")), "--create"}, ssh...)...)
	for name, data := range map[string][]byte{
		"short": seed[:31], "empty": nil, "text": []byte("not a key"), "public": mustRead(t, f.path("raw.json")),
		"damaged": bytes.Replace([]byte(inner.Key), []byte(`"kid":"`), []byte(`"kid":"A`), 1),
	} {
		f.refuse("--key-file", "bad", append([]string{"import", "--key-file", f.write("bad-"+name, data), "--create"}, f.route()...)...)
	}
	if f.stored("bad") != "" || f.stored("other") != "" || f.stored("far") != "" {
		t.Error("a refused import left a key")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestImportIsCheckedBeforeItIsSaved(t *testing.T) {
	f := newFixture(t)
	f.write("stranger", bytes.Repeat([]byte{5}, 32))
	args := append([]string{"import", "--key-file", f.path("stranger"), "--create"}, f.route()...)
	f.refuse("did not accept the key", "guest", args...)
	if f.stored("guest") != "" {
		t.Fatal("an unknown key was saved")
	}
	if remote := f.owner.vault.RemoteMCP; remote != nil && (len(remote.Servers) != 0 || len(remote.Accounts) != 0) {
		t.Fatalf("a failed --create left entries: %+v", remote.Metadata())
	}
	before := f.gateway.Requests.Load()
	f.run("guest", append(args, "--no-check")...)
	if f.stored("guest") == "" || f.gateway.Requests.Load() != before {
		t.Fatal("--no-check did not save without a request")
	}
	f.refuse("did not accept the key", "second", args...)
	if remote := f.owner.vault.RemoteMCP; len(remote.Servers) != 1 || len(remote.Accounts) != 1 {
		t.Fatalf("a failed --create changed other entries: %+v", remote.Metadata())
	}

	// Another server key at the same address must not pass as this server.
	other, _ := json.Marshal(map[string]string{"server_public_key": jack.EncodeBase64URL(otherServer()), "server_kid": jack.KeyID(otherServer())})
	f.write("server.json", other)
	invite := f.write("invite", []byte(f.gateway.Invite(t)))
	if _, _, err := f.try("wrong", append([]string{"enroll", "--invite-file", invite, "--admin", "true", "--create"}, f.route()...)...); err == nil || f.stored("wrong") != "" {
		t.Fatalf("a foreign server was accepted: %v", err)
	}
}

func otherServer() []byte {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public().(ed25519.PublicKey)
}

func TestReplaceKeepsTheConnection(t *testing.T) {
	f := newFixture(t)
	first := f.enrollAdmin("root")
	f.refuse("use --replace", "root", append([]string{"keygen", "--public-file", f.path("x.json")}, f.route()...)...)
	if _, err := os.Stat(f.path("x.json")); err == nil {
		t.Error("a refused command left its output file")
	}
	invite := f.write("second", []byte(f.gateway.Invite(t)))
	// Names are unique on the server, so the old key goes first.
	if err := f.gateway.State.Update(func(e *jackserver.StateEdit) error { e.RemoveKey(first); return nil }); err != nil {
		t.Fatal(err)
	}
	second := f.run("root", "enroll", "--invite-file", invite, "--admin", "true", "--replace")["kid"]
	if second == first || f.run("root", "whoami")["kid"] != second {
		t.Fatal("the key was not replaced")
	}
	f.refuse("no such remote MCP server", "agent", "keygen", "--public-file", f.path("y.json"), "--replace")
}

func TestKeyRotation(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		f := newFixture(t)
		old := f.enrollAdmin("root")
		result := f.run("root", "key-rotate")
		if result["previous_kid"] != old || result["kid"] == old || f.run("root", "whoami")["kid"] != result["kid"] {
			t.Fatalf("rotation: %v", result)
		}
		if _, ok := f.registered(old); ok {
			t.Error("the server still knows the old key")
		}
	})
	t.Run("answer lost", func(t *testing.T) {
		f := newFixture(t)
		old := f.enrollAdmin("root")
		f.gateway.Lose.Store(1)
		if result := f.run("root", "key-rotate"); result["kid"] == old || f.run("root", "whoami")["kid"] != result["kid"] {
			t.Fatalf("rotation: %v", result)
		}
	})
	t.Run("server gone", func(t *testing.T) {
		f := newFixture(t)
		old := f.enrollAdmin("root")
		f.gateway.Lose.Store(3)
		f.refuse(old, "root", "key-rotate")
		if f.stored("root") != old {
			t.Error("the stored key changed without a proof")
		}
	})
	t.Run("save fails twice", func(t *testing.T) {
		f := newFixture(t)
		f.enrollAdmin("root")
		failures := 2
		f.owner.failSaves = &failures
		if result := f.run("root", "key-rotate"); f.stored("root") != result["kid"] {
			t.Fatal("the new key was not saved")
		}
	})
	t.Run("save fails", func(t *testing.T) {
		f := newFixture(t)
		f.enrollAdmin("root")
		failures := 9
		f.owner.failSaves = &failures
		f.refuse("revoke it and enroll again", "root", "key-rotate")
	})
}

func TestSaveWithoutConfirmationIsNotRepeated(t *testing.T) {
	f := newFixture(t)
	deaf := false
	f.owner.deafSaves = &deaf
	f.run("agent", append([]string{"keygen", "--public-file", f.path("a.json"), "--create"}, f.route()...)...)
	deaf = true
	before := f.owner.revision
	f.run("agent", "keygen", "--public-file", f.path("b.json"), "--replace")
	if f.owner.revision != before+1 {
		t.Fatalf("%d changes instead of one", f.owner.revision-before)
	}
}

func TestLostEnrollmentAnswerNamesTheKey(t *testing.T) {
	f := newFixture(t)
	invite := f.write("invite", []byte(f.gateway.Invite(t)))
	f.gateway.Lose.Store(1)
	_, _, err := f.try("root", append([]string{"enroll", "--invite-file", invite, "--admin", "true", "--create"}, f.route()...)...)
	keys := f.gateway.State.View().Keys
	if err == nil || len(keys) != 1 || !strings.Contains(err.Error(), keys[0].Kid) || f.stored("root") != "" {
		t.Fatalf("err=%v keys=%+v", err, keys)
	}
}

func TestConnectionSettingsAreRequiredAndChecked(t *testing.T) {
	f := newFixture(t)
	args := func(change func([]string) []string) []string {
		return append([]string{"keygen", "--public-file", f.path("out.json"), "--create"}, change(f.route())...)
	}
	set := func(name, value string) func([]string) []string {
		return func(route []string) []string {
			i := slices.Index(route, name)
			route[i+1] = value
			return route
		}
	}
	f.refuse("are required", "a", args(func(r []string) []string { return r[:8] })...)
	f.refuse("belong together", "a", args(func(r []string) []string { return r[2:] })...)
	f.refuse("no such SSH account", "a", args(set("--ssh-server", "nowhere"))...)
	f.refuse("no such SSH account", "a", args(set("--ssh-server", "human-only"))...)
	f.refuse("--server-public", "a", args(set("--server-public", f.write("junk", []byte(`{"server_kid":"x"}`))))...)
	f.refuse("no such remote MCP server", "a", append([]string{"keygen", "--public-file", f.path("out.json")}, f.route()...)...)
	f.refuse("no such remote MCP server", "a", "whoami")
	if f.owner.revision != 1 {
		t.Error("a refused command changed the database")
	}
	f.run("a", args(set("--port", "1"))...)
	f.refuse("nothing was sent", "a", "whoami")
	serverID, _, _ := ownermcp.Select(f.owner.vault.RemoteMCP.Metadata(), "pc", "", false)
	if _, err := f.owner.vault.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: serverID, Name: "b", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}}); err != nil {
		t.Fatal(err)
	}
	f.refuse("no mcp-jack key", "b", "whoami")
	f.refuse("no mcp-jack key", "b", append([]string{"keygen", "--public-file", f.path("b.json"), "--replace"}, f.route()...)...)
}

func TestDirectConnectionNeedsNoSSH(t *testing.T) {
	f := newFixture(t)
	for id := range f.owner.vault.Servers {
		delete(f.owner.vault.Servers, id)
	}
	clear(f.owner.vault.Targets)
	address := fmt.Sprintf("http://127.0.0.1:%d/mcp", f.gateway.Port)
	server := []string{"--audience", jackgateway.Audience, "--server-public", f.path("server.json")}
	invite := f.write("invite", []byte(f.gateway.Invite(t)))
	f.run("root", append([]string{"enroll", "--invite-file", invite, "--admin", "true", "--create", "--url", address}, server...)...)
	f.run("root", "whoami")
	f.run("root", "key-rotate")
	f.run("root", "user-list")

	// A credential names the address, so nothing else is needed.
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: address, Aud: jackgateway.Audience, ServerPublicKey: f.gateway.ServerKey, ServerKID: jack.KeyID(f.gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := userkey.ExportPublicEnvelope(issued.PublicIdentity)
	f.run("root", "user-create", "--public", f.write("public", public), "--name", "agent", "--admin", "false")
	f.run("agent", "import", "--key-file", f.write("credential", issued.CredentialBytes()), "--create")
	f.run("agent", "whoami")

	f.refuse("connects directly", "x", append([]string{"keygen", "--public-file", f.path("x"), "--create", "--url", address, "--port", "5"}, server...)...)
	for _, bad := range []string{"http://192.0.2.1", "http://user@localhost:1/mcp", "https://user@host/mcp", "https://host/mcp?x=1", "https://host", "ftp://host/mcp", "HTTPS://host/mcp"} {
		f.refuse("--url", "x", append([]string{"keygen", "--public-file", f.path("x"), "--create", "--url", bad}, server...)...)
	}
	f.run("away", append([]string{"keygen", "--public-file", f.path("away"), "--create", "--url", "http://127.0.0.1:1/mcp"}, server...)...)
	f.refuse("nothing was sent", "away", "whoami")
}

// "localhost" is no literal loopback address, so it is treated as another computer.
func TestHTTPToAnotherComputerIsEncrypted(t *testing.T) {
	f := newFixture(t)
	f.gateway.Restart(t, jackserver.EncryptionRequired)
	local, remote := fmt.Sprintf("http://127.0.0.1:%d/mcp", f.gateway.Port), fmt.Sprintf("http://localhost:%d/mcp", f.gateway.Port)
	mode := func() string { return f.owner.vault.RemoteMCP.Metadata().JackBindings[0].Encryption }
	enroll := []string{"enroll", "--invite-file", f.write("invite", []byte(f.gateway.Invite(t))), "--admin", "true", "--create", "--audience", jackgateway.Audience,
		"--server-public", f.path("server.json"), "--url", remote}
	for _, weaker := range []string{"off", "optional"} {
		f.refuse("needs the encryption mode required", "root", append(slices.Clone(enroll), "--encryption", weaker)...)
	}
	f.run("root", enroll...)
	f.gateway.Wire()
	if result := f.run("root", "call", "--tool", "echo", "--args", `{"text":"marker-private"}`); !strings.Contains(fmt.Sprint(result), "marker-private") {
		t.Errorf("answer: %v", result)
	}
	if wire := f.gateway.Wire(); wire == "" || strings.Contains(wire, "marker-private") || mode() != "required" {
		t.Errorf("mode %q, wire %q", mode(), wire)
	}
	f.run("root", "key-rotate")
	for _, weaker := range []string{"off", "optional"} {
		f.refuse("needs the encryption mode required", "root", "encryption", "--mode", weaker, "--no-check")
	}

	// The credential of a remote server needs no option either.
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: remote, Aud: jackgateway.Audience, ServerPublicKey: f.gateway.ServerKey, ServerKID: jack.KeyID(f.gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := userkey.ExportPublicEnvelope(issued.PublicIdentity)
	f.run("root", "user-create", "--public", f.write("public", public), "--name", "agent", "--admin", "false")
	f.run("agent", "import", "--key-file", f.write("credential", issued.CredentialBytes()), "--create")
	f.run("agent", "whoami")

	// Moving to another address keeps or raises the mode.
	f.run("root", "encryption", "--mode", "required")
	f.run("root", "keygen", "--public-file", f.path("1"), "--replace", "--url", local)
	f.run("root", "keygen", "--public-file", f.path("2"), "--replace", "--encryption", "optional")
	f.run("root", "keygen", "--public-file", f.path("3"), "--replace", "--url", remote)
	for _, b := range f.owner.vault.RemoteMCP.JackBindings {
		if b.URL != remote || b.Encryption != "required" {
			t.Errorf("%s: %s, %q", b.AccountName, b.URL, b.Encryption)
		}
	}
}

func TestReplaceSwitchesTheRoute(t *testing.T) {
	f := newFixture(t)
	f.run("a", append([]string{"keygen", "--public-file", f.path("1"), "--create"}, f.route()...)...)
	route := func() mcpdirectory.JackBindingMetadata { return f.owner.vault.RemoteMCP.Metadata().JackBindings[0] }
	f.run("a", "keygen", "--public-file", f.path("2"), "--replace", "--url", "https://pc.example/mcp")
	if b := route(); b.URL != "https://pc.example/mcp" || b.SSHServerID != "" || b.Port != 0 || b.Audience != jackgateway.Audience {
		t.Fatalf("direct: %+v", b)
	}
	f.refuse("are required", "a", "keygen", "--public-file", f.path("3"), "--replace", "--port", "7")
	f.run("a", "keygen", "--public-file", f.path("3"), "--replace", "--port", "7", "--ssh-server", "box", "--ssh-account", "deploy")
	if b := route(); b.URL != "" || b.SSHAccount != "deploy" || b.Port != 7 {
		t.Fatalf("through SSH: %+v", b)
	}
}

func TestApplicationToolsAreListedAndCalled(t *testing.T) {
	f := newFixture(t)
	f.enrollAdmin("root") // through SSH
	f.run("agent", "keygen", "--public-file", f.path("agent.json"), "--create", "--url", fmt.Sprintf("http://127.0.0.1:%d/mcp", f.gateway.Port),
		"--audience", jackgateway.Audience, "--server-public", f.path("server.json"))
	f.refuse("did not accept the key", "agent", "tools")
	f.run("root", "user-create", "--public", f.path("agent.json"), "--name", "agent", "--admin", "false")
	arguments := `{"name":"\u044f","list":[1,2.50],"big":12345678901234567890}`
	for _, account := range []string{"root", "agent"} {
		_, out, err := f.try(account, "tools")
		var tools []struct{ Name, Description string }
		if err != nil || json.Unmarshal([]byte(out), &tools) != nil || len(tools) != 2 || tools[0].Name != "echo" || tools[1].Description != "Synthetic fail" {
			t.Fatalf("%s tools: %q, %v", account, out, err)
		}
		want := `{"content":[{"text":` + arguments + `,"type":"text"}],"isError":false}` + "\n"
		for _, args := range [][]string{{"--args", arguments}, {"--args-file", f.write("args.json", []byte(arguments+"\n"))}} {
			if _, out, err := f.try(account, append([]string{"call", "--tool", "echo"}, args...)...); err != nil || out != want {
				t.Fatalf("%s call: %q, %v", account, out, err)
			}
		}
	}
	// {{KEY}} becomes the value of a global secret, and the answer hides it.
	for name, value := range map[string]string{"TOKEN": "va\"lue-1", "NUMBER": "424242"} {
		if _, err := f.owner.vault.SetSecret("", name, "", []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan string, 1)
	f.gateway.Received = func(arguments string) { got <- arguments }
	_, out, err := f.try("agent", "call", "--tool", "echo", "--args", `{"a":"x {{TOKEN}} {{OTHER}}","n":[424242,1.50],"m":"{{NUMBER}}"}`)
	f.gateway.Received = nil
	if sent := <-got; err != nil || sent != `{"a":"x va\"lue-1 {{OTHER}}","m":"424242","n":[424242,1.50]}` {
		t.Fatalf("the server got %q, %v", sent, err)
	}
	if strings.Contains(out, "lue-1") || strings.Contains(out, "424242") || strings.Count(out, "[REDACTED]") != 3 || !strings.Contains(out, "{{OTHER}}") || !strings.Contains(out, "1.50") {
		t.Fatalf("the answer %q", out)
	}
	if _, out, err := f.try("agent", "call", "--tool", "echo"); err != nil || !strings.Contains(out, `"text":{}`) {
		t.Fatalf("without arguments: %q, %v", out, err)
	}
	// The result of a failed tool is printed, and the command fails.
	if _, out, err := f.try("agent", "call", "--tool", "fail"); err == nil || err.Error() != "the tool reported an error" || !strings.Contains(out, `"it {failed}\u001b[2J"`) {
		t.Fatalf("failed tool: %q, %v", out, err)
	}
	f.refuse(`unknown tool\u001b[2J`, "agent", "call", "--tool", "missing")
	f.refuse("not a valid tool result", "agent", "call", "--tool", "broken")
	before := f.gateway.Requests.Load()
	f.refuse("ssjack jack commands", "root", "call", "--tool", "jack.admin.user.list")
	for _, bad := range []string{"[]", "null", "{} {}", "text"} {
		f.refuse("--args: want one JSON object", "agent", "call", "--tool", "echo", "--args", bad)
	}
	f.refuse("--args-file: not a readable", "agent", "call", "--tool", "echo", "--args-file", f.path("none"))
	if f.gateway.Requests.Load() != before {
		t.Fatal("a refused call reached the server")
	}
	f.gateway.Lose.Store(1)
	f.refuse("the result is unknown", "agent", "call", "--tool", "echo")
	if f.gateway.Requests.Load() != before+1 {
		t.Fatal("a call with an unknown result was repeated")
	}
}

func TestArguments(t *testing.T) {
	good := [][]string{
		{"whoami"}, {"user-get", "--kid=abc"}, {"whoami", "--server", "pc", "--account", "root"},
		{"import", "--key-file", "k", "--create", "--no-check"},
		{"tools"}, {"call", "--tool", "t"}, {"call", "--tool", "t", "--args", `{"a":"--b"}`},
	}
	for _, args := range good {
		if _, err := parse(args, "pc", "root"); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	bad := [][]string{
		{}, {"nothing"}, {"whoami", "extra"}, {"whoami", "--kid", "x"}, {"user-get"}, {"user-get", "--kid"}, {"user-get", "--kid", ""},
		{"user-get", "--kid", "a", "--kid", "b"}, {"user-get", "--kid", "--admin"}, {"user-get", "--kid", "a\x1b[2J"},
		{"user-set-admin", "--kid", "a", "--admin", "yes"}, {"invite-create", "--invite-file", "f", "--admin", "true", "--ttl-seconds", "0"},
		{"invite-create", "--invite-file", "f", "--admin", "true", "--ttl-seconds", "+5"}, {"keygen", "--public-file", "f", "--port", "65536"},
		{"keygen", "--public-file", "f", "--create=true"}, {"keygen", "--public-file", "f", "--create", "--replace"},
		{"call"}, {"tools", "--tool", "t"}, {"call", "--tool", "t", "--args", "{}", "--args-file", "f"},
		{"whoami", "--server", "another"}, {"import", "--key-file", "k", "--key", "secret"},
	}
	for _, args := range bad {
		if _, err := parse(args, "pc", "root"); err != ErrArguments {
			t.Errorf("%q was accepted: %v", args, err)
		}
	}
	for _, selected := range [][2]string{{"", "root"}, {"pc", ""}, {"bad name", "root"}} {
		if _, err := parse([]string{"whoami"}, selected[0], selected[1]); err != ErrArguments {
			t.Errorf("%q was accepted", selected)
		}
	}
	flags := flag.NewFlagSet("ssjack", flag.ContinueOnError)
	flags.String("mode", "", "")
	_ = flags.Parse([]string{"--mode", "full"})
	if _, err := Run(context.Background(), flags, "", "pc", "root", []string{"whoami"}); err != ErrArguments {
		t.Errorf("a foreign global option was accepted: %v", err)
	}
}

func TestEncryptionModes(t *testing.T) {
	f := newFixture(t)
	f.enrollAdmin("root")
	call := []string{"call", "--tool", "echo", "--args", `{"text":"marker-private"}`}
	off, optional, required := jackserver.EncryptionOff, jackserver.EncryptionOptional, jackserver.EncryptionRequired
	const plain, secret = "plain", "encrypted"
	for server, clients := range map[jackserver.Encryption]map[string]string{
		off:      {"off": plain, "optional": plain, "required": "does not offer encryption"},
		optional: {"off": plain, "optional": secret, "required": secret},
		required: {"off": "accepts only encrypted requests", "optional": secret, "required": secret},
	} {
		f.gateway.Restart(t, server)
		for mode, want := range clients {
			f.run("root", "encryption", "--mode", mode, "--no-check")
			f.gateway.Wire()
			result, _, err := f.try("root", call...)
			visible := strings.Contains(f.gateway.Wire(), "marker-private")
			switch want {
			case plain, secret:
				if err != nil || !strings.Contains(fmt.Sprint(result), "marker-private") || visible != (want == plain) {
					t.Errorf("server %s, client %s: %v, visible %v", server, mode, err, visible)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), want) || mode == "required" && visible {
					t.Errorf("server %s, client %s: %v, visible %v", server, mode, err, visible)
				}
			}
		}
	}
}

func TestChangingTheEncryptionMode(t *testing.T) {
	f := newFixture(t)
	kid := f.enrollAdmin("root")
	mode := func() string { return f.owner.vault.RemoteMCP.Metadata().JackBindings[0].Encryption }
	f.gateway.Restart(t, jackserver.EncryptionOff)
	f.refuse("the mode was not changed: the server does not offer encryption", "root", "encryption", "--mode", "required")
	if mode() != "" {
		t.Errorf("a refused mode was stored: %q", mode())
	}
	f.gateway.Restart(t, jackserver.EncryptionRequired)
	f.refuse("the mode was not changed: the server accepts only encrypted requests", "root", "encryption", "--mode", "off")
	if result := f.run("root", "encryption", "--mode", "required"); result["kid"] != kid || result["encryption"] != "required" || mode() != "required" {
		t.Errorf("result %v, stored %q", result, mode())
	}
	if rotated := f.run("root", "key-rotate"); rotated["previous_kid"] != kid || mode() != "required" {
		t.Errorf("the rotation lost the mode: %v, %q", rotated, mode())
	}
	f.run("root", "encryption", "--mode", "optional")
	if mode() != "" {
		t.Errorf("stored %q", mode())
	}
	f.refuse("no such remote MCP server and account", "nobody", "encryption", "--mode", "off")

	// Enrollment works although it cannot be encrypted.
	invite := f.write("second", []byte(f.gateway.Invite(t)))
	f.run("second", append([]string{"enroll", "--invite-file", invite, "--admin", "true", "--create", "--encryption", "required"}, f.route()...)...)
	f.run("second", "whoami")
	f.run("second", "keygen", "--public-file", f.path("next.json"), "--replace")
	for _, binding := range f.owner.vault.RemoteMCP.JackBindings {
		if want := map[string]string{"second": "required"}[binding.AccountName]; binding.Encryption != want {
			t.Errorf("%s: stored %q, want %q", binding.AccountName, binding.Encryption, want)
		}
	}
}

// The server forgets its sessions, but not its users, when it restarts.
func TestLongConnectionSurvivesAServerRestart(t *testing.T) {
	f := newFixture(t)
	f.enrollAdmin("root")
	r, err := parse([]string{"whoami"}, "pc", "root")
	if err != nil {
		t.Fatal(err)
	}
	s := &session{ctx: t.Context(), owner: testOwner{f.owner}, request: r}
	server, signer, err := s.connect()
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	defer server.Close()
	f.gateway.Opened.Store(0)
	for want := range 3 {
		if _, err := server.RunTool(t.Context(), "echo", json.RawMessage(`{"n":1}`)); err != nil {
			t.Fatal(err)
		}
		if got := f.gateway.Opened.Load(); got != int32(want+1) {
			t.Errorf("%d sessions, want %d", got, want+1)
		}
		f.gateway.Restart(t, jackserver.EncryptionRequired)
	}
}

func TestOutputCannotControlTheTerminal(t *testing.T) {
	if got := printable("a\x1b[2J\u009b1m\u202eя😀"); got != `a\u001b[2J\u009b1m\u202e\u044f\ud83d\ude00` {
		t.Errorf("%q", got)
	}
}

// Every "ssjack jack" example of the built-in help must be accepted.
func TestHelpExamplesAreAccepted(t *testing.T) {
	checked, topics := 0, []string{""}
	for _, topic := range append(topics, Names()...) {
		var text bytes.Buffer
		// Some commands share the topic of another one.
		if _, err := help.Handle(append([]string{"help", "jack"}, strings.Fields(topic)...), &text); err != nil {
			continue
		}
		_, examples, _ := strings.Cut(text.String(), "Examples:\n")
		for _, line := range strings.Split(examples, "\n") {
			args := strings.Fields(line)
			if len(args) < 3 || args[1] != "jack" {
				continue
			}
			for i := range args {
				args[i] = strings.Trim(args[i], "'")
			}
			if _, err := parse(args[2:], "", ""); err != nil {
				t.Errorf("%q: %v", line, err)
			}
			checked++
		}
	}
	if checked < 15 {
		t.Errorf("only %d examples were found", checked)
	}
}
