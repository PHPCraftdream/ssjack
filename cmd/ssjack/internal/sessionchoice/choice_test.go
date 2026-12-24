package sessionchoice

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/sessionmemory"
	"github.com/PHPCraftdream/ssjack/internal/sessionselect"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type database struct {
	*vault.Vault
	t   *testing.T
	ids map[string]string // secrets and servers by name
}

func newDatabase(t *testing.T) *database {
	t.Helper()
	d := &database{Vault: vault.NewDirectory(), t: t, ids: map[string]string{}}
	t.Cleanup(d.Close)
	return d
}

func (d *database) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

func target(usage string) vault.Target {
	key, _, _, _, _ := ssh.ParseAuthorizedKey([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	return vault.Target{Address: "box.invalid:22", User: "deploy", Password: []byte("synthetic password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(key))}, Usage: usage}
}

func (d *database) server(name, account, usage string) {
	d.t.Helper()
	id, err := d.AddServer(name, account, target(usage))
	d.must(err)
	d.ids[name] = id
}

func (d *database) secret(name, server string) {
	d.t.Helper()
	id, err := d.SetSecret("", name, d.ids[server], []byte("synthetic value of "+name))
	d.must(err)
	d.ids[name] = id
}

func (d *database) mcp(name string) string {
	d.t.Helper()
	if d.RemoteMCP == nil {
		d.RemoteMCP = mcpdirectory.New()
	}
	server, err := d.RemoteMCP.AddServer(name, "https://"+name+".invalid/mcp")
	d.must(err)
	account, err := d.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: server, Name: "main", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	d.must(err)
	return account
}

// checked lists the names that are chosen in advance, and the new ones.
func checked(o *Offer) (names, fresh []string) {
	for _, i := range o.items {
		if i.entry.Checked && !i.hidden {
			names = append(names, i.entry.Name)
		}
		if i.entry.New {
			fresh = append(fresh, i.entry.Name)
		}
	}
	return names, fresh
}

// choose toggles rows by name, confirms and remembers like a session start.
func (d *database) choose(options Options, toggle ...string) Choice {
	d.t.Helper()
	o := New(d.Vault, options)
	model, err := o.Model()
	d.must(err)
	for _, name := range toggle {
		Press(model, name)
	}
	chosen, confirmed := Confirm(model)
	choice, ok := o.Apply(chosen)
	if !confirmed || !ok {
		d.t.Fatal("the choice was not accepted")
	}
	d.LastSession = choice.Record
	// The record survives the database file.
	d.must(d.LastSession.Validate())
	return choice
}

func press(model *sessionselect.Model, keys ...rune) {
	for _, key := range keys {
		message := tea.KeyPressMsg{Code: key}
		if key >= ' ' && key <= '~' {
			message.Text = string(key)
		}
		model.Update(message)
	}
}

// Press finds a row by its name and toggles it.
func Press(model *sessionselect.Model, name string) {
	press(model, '/')
	press(model, []rune(name)...)
	press(model, tea.KeyEnter, tea.KeySpace, tea.KeyEsc)
}

// Confirm starts, also without a connection.
func Confirm(model *sessionselect.Model) ([]bool, bool) {
	press(model, tea.KeyEnter, tea.KeyEnter)
	return model.Result()
}

func names(c Choice) []string {
	var result []string
	for _, account := range c.SSH {
		result = append(result, account.Name)
	}
	return result
}

func TestFirstStartChoosesOnlyTheUsualSSHAccount(t *testing.T) {
	d := newDatabase(t)
	d.server("box", "deploy", "agent")
	d.secret("TOKEN", "")
	d.mcp("docs")
	if got, fresh := checked(New(d.Vault, Options{})); !slices.Equal(got, []string{"box/deploy"}) || fresh != nil {
		t.Errorf("chosen %v, new %v", got, fresh)
	}
	d.server("nas", "backup", "both")
	d.server("office", "me", "human")
	o := New(d.Vault, Options{})
	if got, _ := checked(o); got != nil {
		t.Errorf("chosen between two accounts: %v", got)
	}
	if slices.ContainsFunc(o.items, func(i item) bool { return i.entry.Name == "office/me" }) {
		t.Error("an account for people was offered")
	}
	if got, _ := checked(New(d.Vault, Options{Profile: d.Servers[d.ids["nas"]].Accounts["backup"]})); !slices.Equal(got, []string{"nas/backup"}) {
		t.Errorf("named account: %v", got)
	}
}

func TestChoiceIsRememberedUntilAnEntryChanges(t *testing.T) {
	d := newDatabase(t)
	d.server("box", "deploy", "agent")
	d.server("nas", "backup", "agent")
	d.secret("GLOBAL", "")
	d.secret("LOCAL", "nas")
	d.secret("UNUSED", "")
	docs, wiki := d.mcp("docs"), d.mcp("wiki")

	c := d.choose(Options{}, "box/deploy", "nas/backup", "docs/main", "GLOBAL", "LOCAL")
	if !slices.Equal(names(c), []string{"box/deploy", "nas/backup"}) || len(c.MCP) != 1 || c.MCP[0].AccountID != docs {
		t.Fatalf("ssh %v, mcp %v", names(c), c.MCP)
	}
	if !maps.Equal(c.Secrets, map[string]bool{d.ids["GLOBAL"]: true, d.ids["LOCAL"]: true}) {
		t.Errorf("secrets %v", c.Secrets)
	}
	usable := d.UsableSecrets(d.ids["nas"], c.Secrets)
	if len(usable) != 2 || usable["UNUSED"] != nil || len(d.UsableSecrets("", c.Secrets)) != 1 || len(d.UsableSecrets("", nil)) != 0 {
		t.Errorf("usable: %d", len(usable))
	}

	same := New(d.Vault, Options{})
	if again := same.Choice(); !slices.Equal(names(again), names(c)) || !again.Record.Equal(c.Record) || !maps.Equal(again.Secrets, c.Secrets) {
		t.Error("the next start does not offer the same choice")
	}
	summary := same.Summary(c)
	if summary != "This session may use: SSH box/deploy, SSH nas/backup, MCP docs/main, 2 of 3 secrets" {
		t.Errorf("summary %q", summary)
	}

	// A new value keeps the choice; another address, another endpoint and a
	// replaced secret do not.
	if _, err := d.SetSecret(d.ids["GLOBAL"], "RENAMED", "", []byte("another value")); err != nil {
		t.Fatal(err)
	}
	moved := target("agent")
	moved.User = "root"
	d.must(d.SetAccount(d.ids["nas"], "backup", moved))
	server := d.RemoteMCP.Accounts[docs].ServerID
	d.must(d.RemoteMCP.EditServer(server, "docs", "https://other.invalid/mcp", true))
	d.must(d.RemoveSecretBinding(d.ids["LOCAL"]))
	d.secret("LOCAL", "nas")
	got, fresh := checked(New(d.Vault, Options{}))
	if !slices.Equal(got, []string{"box/deploy", "RENAMED"}) {
		t.Errorf("still chosen: %v", got)
	}
	slices.Sort(fresh)
	if !slices.Equal(fresh, []string{"LOCAL", "docs/main", "nas/backup"}) {
		t.Errorf("new: %v", fresh)
	}
	_ = wiki
}

func TestSessionWithoutSSHKeepsTheRememberedAccounts(t *testing.T) {
	d := newDatabase(t)
	d.server("box", "deploy", "agent")
	d.mcp("docs")
	d.choose(Options{}, "docs/main")
	c := d.choose(Options{NoSSH: true})
	if len(c.SSH) != 0 || len(c.MCP) != 1 || c.Context() != mcpdirectory.NoSSH {
		t.Fatalf("%v %v", names(c), c.MCP)
	}
	if got, _ := checked(New(d.Vault, Options{})); !slices.Equal(got, []string{"box/deploy", "docs/main"}) {
		t.Errorf("the next start: %v", got)
	}
}

func TestEarlierMCPChoiceIsTakenOver(t *testing.T) {
	d := newDatabase(t)
	d.server("box", "deploy", "agent")
	account := d.mcp("docs")
	binding, err := d.RemoteMCP.CurrentBinding(account)
	d.must(err)
	d.must(d.RememberRemoteMCP(d.ids["box"], "deploy", []mcpdirectory.Binding{binding}))
	if got, _ := checked(New(d.Vault, Options{})); !slices.Equal(got, []string{"box/deploy", "docs/main"}) {
		t.Errorf("chosen: %v", got)
	}
}

func TestNothingIsAskedWithoutAnAlternative(t *testing.T) {
	d := newDatabase(t)
	if New(d.Vault, Options{NoSSH: true}).Decide() {
		t.Error("an empty database asks")
	}
	d.server("box", "deploy", "agent")
	profile := d.Servers[d.ids["box"]].Accounts["deploy"]
	if o := New(d.Vault, Options{}); o.Decide() || len(o.Choice().SSH) != 1 {
		t.Error("one account asks or is not used")
	}
	d.server("nas", "backup", "agent")
	if !New(d.Vault, Options{}).Decide() || New(d.Vault, Options{Profile: profile}).Decide() || New(d.Vault, Options{NoSSH: true}).Decide() {
		t.Error("two accounts")
	}
	d.secret("TOKEN", "")
	if o := New(d.Vault, Options{Profile: profile}); !o.Decide() || o.HasMCP() {
		t.Error("a secret is not asked for")
	}
}

type keeperFunc func() error

func (f keeperFunc) RememberSessionAt(context.Context, uint64, [32]byte, string, []mcpdirectory.Binding, *sessionmemory.Record) error {
	return f()
}

func TestPendingRotationDoesNotStopASession(t *testing.T) {
	other := errors.New("synthetic failure")
	for name, test := range map[string]struct {
		failure error
		needed  bool // remote MCP connections need the saved choice
		saved   bool
		want    error
	}{
		"saved":            {nil, false, true, nil},
		"pending":          {ownerdb.ErrPending, false, false, nil},
		"pending with MCP": {ownerdb.ErrPending, true, false, ownerdb.ErrPending},
		"other failure":    {other, false, false, other},
	} {
		saved, err := Remember(t.Context(), keeperFunc(func() error { return test.failure }), [32]byte{1}, Choice{}, test.needed)
		if saved != test.saved || err != test.want {
			t.Errorf("%s: %v, %v", name, saved, err)
		}
	}
}
