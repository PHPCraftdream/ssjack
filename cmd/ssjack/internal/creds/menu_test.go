package creds

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	jack "github.com/PHPCraftdream/mcp-jack"
	jackserver "github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/testsupport/jackgateway"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
)

// form opens the shared form of one owner command.
func (f *fixture) form(args ...string) *ownertui.Model {
	f.t.Helper()
	request, err := ownercommand.Parse(args, "", "")
	if err != nil {
		f.t.Fatalf("%v: %v", args, err)
	}
	m := ownertui.New(f.t.Context(), f.owner.Backend())
	m.SetCredentialTools(Menu{Owner: f.owner})
	if err := m.ConfigureCommand(request); err != nil {
		f.t.Fatalf("%v: %v", args, err)
	}
	return m
}

func selected(m *ownertui.Model) string {
	for _, line := range strings.Split(m.View().Content, "\n") {
		if strings.HasPrefix(line, "> ") {
			return line[2:]
		}
	}
	return ""
}

// apply types the confirmation and runs the form.
func apply(m *ownertui.Model, confirmation string) error {
	fill(m, map[string]string{"Confirmation": confirmation})
	return m.CommandResult()
}

func fill(m *ownertui.Model, values map[string]string) {
	for i := 0; i < 20 && selected(m) != "[Apply]"; i++ {
		label, _, _ := strings.Cut(selected(m), ": ")
		if value, ok := values[label]; ok {
			m.Update(tea.PasteMsg{Content: value})
		}
		m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	_, command := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	for command != nil {
		message := command()
		if _, quit := message.(tea.QuitMsg); quit {
			break
		}
		_, command = m.Update(message)
	}
}

func (f *fixture) menu(confirmation string, args ...string) string {
	f.t.Helper()
	m := f.form(args...)
	if err := apply(m, confirmation); err != nil {
		f.t.Fatalf("%v: %v\n%s", args, err, m.View().Content)
	}
	return m.Notice()
}

func (f *fixture) menuRefuses(want, confirmation string, args ...string) {
	f.t.Helper()
	before := f.owner.Revision
	m := f.form(args...)
	err := apply(m, confirmation)
	if err == nil || !strings.Contains(err.Error(), want) || f.owner.Revision != before {
		f.t.Errorf("%v: %v; want %q and no change", args, err, want)
	}
}

const plaintext = "EXPORT PLAINTEXT"

func TestMenuHandlesSecretsAndSSHAccounts(t *testing.T) {
	f := newFixture(t)
	f.file("value", "menu value\n")
	if notice := f.menu("", "import-secret", "--scope", "global", "--name", "TOKEN", "--file", f.path("value")); !strings.Contains(notice, "stays on disk") {
		t.Errorf("notice %q", notice)
	}
	f.menuRefuses("exists already", "", "import-secret", "--scope", "global", "--name", "TOKEN", "--file", f.path("value"))
	secret := []string{"export-secret", "--scope", "global", "--secret", "TOKEN", "--destination"}
	f.menuRefuses("type "+plaintext, "yes", append(secret, f.path("out"))...)
	f.menuRefuses("must be a new file", plaintext, append(secret, f.path("value"))...)
	if notice := f.menu(plaintext, append(secret, f.path("out"))...); notice != "Exported without encryption: global secret TOKEN." || f.read("out") != "menu value" {
		t.Errorf("notice %q, file %q", notice, f.read("out"))
	}

	f.file("host.pub", hostKey(t))
	for _, account := range []string{"main", "second"} {
		f.typed = []string{"password of " + account}
		line := "set ssh --server box --login root --account " + account
		if account == "main" {
			line += " --address box.invalid:22 --host-key-file " + f.path("host.pub")
		}
		f.run(line)
	}
	f.menu("", "import-secret", "--scope", "server", "--server", "box", "--name", "LOCAL", "--file", f.path("value"))
	f.menu(plaintext, "export-ssh", "--server", "box", "--account", "second", "--destination", f.path("ssh"))
	if f.read("ssh") != "password of second" {
		t.Errorf("exported %q", f.read("ssh"))
	}
	f.menuRefuses("type REMOVE", "remove", "remove-account", "--server", "box", "--account", "second")
	f.menu("REMOVE", "remove-account", "--server", "box", "--account", "second")
	f.menuRefuses("has secrets of its own", "REMOVE", "remove-server", "--server", "box")
	f.run("delete secret --server box --name LOCAL --yes")
	f.menu("REMOVE", "remove-server", "--server", "box")
	if len(f.owner.Vault.Servers)+len(f.owner.Vault.Targets) != 0 {
		t.Error("the removed server left records")
	}
}

func TestMenuHandlesRemoteKeys(t *testing.T) {
	f := newFixture(t)
	gateway := jackgateway.Start(t)
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: fmt.Sprintf("http://127.0.0.1:%d/mcp", gateway.Port), Aud: jackgateway.Audience, ServerPublicKey: gateway.ServerKey, ServerKID: jack.KeyID(gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.file("credential", string(issued.CredentialBytes()))
	line := []string{"import-jack-key", "--mcp-server", "pc", "--mcp-account", "agent", "--file", f.path("credential")}
	if err := apply(f.form(line...), ""); err == nil || !strings.Contains(err.Error(), "did not accept the key") || len(f.owner.Vault.RemoteMCP.Accounts) != 0 {
		t.Errorf("an unknown key: %v", err)
	}
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: issued.PublicIdentity.KID(), PublicKey: jack.EncodeBase64URL(issued.PublicIdentity.PublicKey()), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.menu("", line...)
	mode := func() string { return f.owner.Vault.RemoteMCP.Metadata().JackBindings[0].Encryption }
	f.menuRefuses("must be off, optional or required", "", "edit-jack-encryption", "--server", "pc", "--account", "agent", "--encryption", "yes")
	f.menu("", "edit-jack-encryption", "--server", "pc", "--account", "agent", "--encryption", "required")
	if mode() != "required" {
		t.Errorf("the menu stored %q", mode())
	}
	gateway.Restart(t, jackserver.EncryptionRequired)
	f.menuRefuses("accepts only encrypted requests", "", "edit-jack-encryption", "--server", "pc", "--account", "agent", "--encryption", "off")
	f.menu(plaintext, "export-jack-key", "--server", "pc", "--account", "agent", "--destination", f.path("exported"))
	if f.read("exported") != f.read("credential") {
		t.Error("the exported credential differs from the imported one")
	}

	f.typed = []string{"typed-token"}
	f.run("set mcp --server docs --account main --auth bearer --url https://docs.invalid/mcp")
	f.menu(plaintext, "export-mcp-credential", "--server", "docs", "--account", "main", "--destination", f.path("token"))
	if f.read("token") != "typed-token" {
		t.Errorf("exported %q", f.read("token"))
	}
}

func TestMenuRefusesAFormOfAnOlderState(t *testing.T) {
	f := newFixture(t)
	f.run("import secret --name TOKEN --file", f.file("value", "some value"))
	m := f.form("export-secret", "--scope", "global", "--secret", "TOKEN", "--destination", f.path("out"))
	f.run("import secret --name OTHER --file", f.path("value"))
	if err := apply(m, plaintext); err == nil || !strings.Contains(err.Error(), "changed since this form was opened") {
		t.Errorf("a stale form: %v", err)
	}
}

func TestMenuShowsTheReasonAndStaysOpen(t *testing.T) {
	f := newFixture(t)
	m := ownertui.New(t.Context(), f.owner.Backend())
	m.SetCredentialTools(Menu{Owner: f.owner})
	m.Update(m.Init()())
	for _, label := range []string{"Global secrets", "[Import secret from a file]"} {
		for i := 0; i < 20 && selected(m) != label; i++ {
			m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
		}
		if selected(m) != label {
			t.Fatalf("the menu has no %q", label)
		}
		m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	}
	fill(m, map[string]string{"Secret name": "TOKEN", "Value file": f.path("missing")})
	if screen := m.View().Content; !strings.Contains(screen, `Not done: "value file: `) {
		t.Errorf("no reason on the screen:\n%s", screen)
	}
}

// "localhost" is no literal loopback address, so it is treated as another computer.
func TestMenuEncryptsHTTPToAnotherComputer(t *testing.T) {
	f := newFixture(t)
	gateway := jackgateway.Start(t)
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: fmt.Sprintf("http://localhost:%d/mcp", gateway.Port), Aud: jackgateway.Audience, ServerPublicKey: gateway.ServerKey, ServerKID: jack.KeyID(gateway.ServerKey)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.State.Update(func(e *jackserver.StateEdit) error {
		e.PutKey(jackserver.RegistryEntry{Kid: issued.PublicIdentity.KID(), PublicKey: jack.EncodeBase64URL(issued.PublicIdentity.PublicKey()), Name: "agent"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.file("credential", string(issued.CredentialBytes()))
	line := []string{"import-jack-key", "--mcp-server", "pc", "--mcp-account", "agent", "--file", f.path("credential")}
	f.menuRefuses("needs the encryption mode required", "", append(line, "--encryption", "optional")...)
	f.menu("", line...)
	if mode := f.owner.Vault.RemoteMCP.Metadata().JackBindings[0].Encryption; mode != "required" {
		t.Errorf("the menu stored %q", mode)
	}
	f.menuRefuses("needs the encryption mode required", "", "edit-jack-encryption", "--server", "pc", "--account", "agent", "--encryption", "off")
}
