package ownercommands

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

const keyPhrase = "synthetic-input-secret"

func writeKey(t *testing.T, phrase string) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if phrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "synthetic")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "synthetic", []byte(phrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func command(t *testing.T, b *backend, args ...string) *ownertui.Model {
	t.Helper()
	request, err := ownercommand.Parse(args, "", "")
	if err != nil {
		t.Fatal(err)
	}
	m := ownertui.New(context.Background(), b)
	if err := m.ConfigureCommand(request); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestKeyFileImportHandlesPassphraseAndWarnsAboutPlainSource(t *testing.T) {
	for name, tc := range map[string]struct {
		stored, typed string
		want          error
		notice        string
	}{
		"plain source":        {"", "", nil, owneredit.UnencryptedKeyNotice},
		"encrypted source":    {keyPhrase, keyPhrase, nil, ""},
		"missing passphrase":  {keyPhrase, "", owneredit.ErrKeyPassphraseRequired, ""},
		"wrong passphrase":    {keyPhrase, "synthetic-wrong", owneredit.ErrKeyPassphrase, ""},
		"unreadable key file": {"", "", owneredit.ErrKeyUnreadable, ""},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeKey(t, tc.stored)
			if tc.want == owneredit.ErrKeyUnreadable {
				path += "-absent"
			}
			b := fixture(t)
			m := command(t, b, "add-account", "--server", "production", "--account", "second", "--login", "second", "--key-file", path)
			values := map[string]string{}
			if tc.typed != "" {
				values["Key passphrase"] = tc.typed
			}
			apply(t, m, values)
			err := m.CommandResult()
			_, added := b.state.Servers[strings.Repeat("01", 16)].Accounts["second"]
			if tc.want == nil && (err != nil || !added) {
				t.Fatalf("import failed: %v", err)
			}
			if tc.want != nil && (!errors.Is(err, tc.want) || !errors.Is(err, ownercommand.ErrOperation) || added || strings.Contains(err.Error(), path)) {
				t.Fatalf("result = %v, want %v", err, tc.want)
			}
			if m.Notice() != tc.notice {
				t.Fatalf("notice = %q", m.Notice())
			}
		})
	}
}

func TestKeyPassphraseFieldAppearsOnlyForAKeyFile(t *testing.T) {
	m := menu(t, fixture(t), "production", "", "[Add SSH account]")
	if strings.Contains(m.View().Content, "Key passphrase") {
		t.Fatal("passphrase offered without a key file")
	}
	for range 3 {
		key(m, 9)
	}
	secretEntry(t, m, "synthetic-absent-key")
	if !strings.Contains(m.View().Content, "Key passphrase") {
		t.Fatal("passphrase not offered for a key file")
	}
	for range 3 {
		key(m, 9)
	}
	if selected(m) != "[Apply]" {
		t.Fatalf("focus = %q", selected(m))
	}
	drain(m, key(m, 13))
	if view := m.View().Content; !strings.Contains(view, "cannot read the SSH private-key file") || strings.Contains(view, "synthetic") {
		t.Fatal("refused key file did not report a fixed reason")
	}
}

func focusOn(t *testing.T, m *ownertui.Model, label string) {
	t.Helper()
	for range 24 {
		if strings.HasPrefix(selected(m), label+": ") {
			return
		}
		key(m, tea.KeyTab)
	}
	t.Fatalf("form field is unreachable: %s", label)
}

func retype(t *testing.T, m *ownertui.Model, value string) {
	t.Helper()
	focusOn(t, m, "Authentication")
	for range len("password") {
		key(m, tea.KeyBackspace)
	}
	m.Update(tea.PasteMsg{Content: value})
}

func wiped(value []byte) bool { return bytes.Equal(value, make([]byte, len(value))) }

func TestChangingTheKeyFileOrAuthenticationWipesDependentHiddenValues(t *testing.T) {
	entered := func(t *testing.T, m *ownertui.Model, label, value string) []byte {
		t.Helper()
		focusOn(t, m, label)
		return secretEntry(t, m, value)
	}
	form := func(t *testing.T) (*backend, *ownertui.Model, []byte, []byte) {
		b := fixture(t)
		m := menu(t, b, "production", "", "[Add SSH account]")
		m.Update(tea.PasteMsg{Content: "second"})
		focusOn(t, m, "SSH login")
		m.Update(tea.PasteMsg{Content: "second"})
		path := entered(t, m, "Credential", writeKey(t, keyPhrase))
		return b, m, path, entered(t, m, "Key passphrase", keyPhrase)
	}
	submit := func(t *testing.T, m *ownertui.Model) string {
		t.Helper()
		focusOn(t, m, "Usage")
		for selected(m) != "[Apply]" {
			key(m, tea.KeyTab)
		}
		drain(m, key(m, 13))
		return m.View().Content
	}
	added := func(b *backend) bool {
		_, ok := b.state.Servers[strings.Repeat("01", 16)].Accounts["second"]
		return ok
	}

	t.Run("another key file", func(t *testing.T) {
		b, m, _, phrase := form(t)
		entered(t, m, "Credential", writeKey(t, keyPhrase))
		if !wiped(phrase) {
			t.Fatal("the passphrase of the previous file was kept")
		}
		if view := submit(t, m); !strings.Contains(view, owneredit.ErrKeyPassphraseRequired.Error()) || added(b) {
			t.Fatal("the previous passphrase was submitted with another file")
		}
	})
	t.Run("key path is not a password", func(t *testing.T) {
		b, m, path, phrase := form(t)
		retype(t, m, "password")
		if !wiped(path) || !wiped(phrase) {
			t.Fatal("hidden values of the previous authentication type were kept")
		}
		submit(t, m)
		if added(b) {
			t.Fatal("a key path was saved as a password")
		}
	})
	t.Run("password is not a key path", func(t *testing.T) {
		m := menu(t, fixture(t), "production", "", "[Add SSH account]")
		retype(t, m, "password")
		password := entered(t, m, "Credential", keyPhrase)
		retype(t, m, "key")
		if !wiped(password) || strings.Contains(m.View().Content, "Key passphrase") {
			t.Fatal("a password was kept as a key path")
		}
	})
}

func TestChangingTheProxyRouteOrMCPAuthenticationWipesTheHiddenValue(t *testing.T) {
	for _, tc := range []struct {
		path           []string
		server, secret string
		changed        string
	}{
		{[]string{"[Edit SSH proxy]"}, "production", "Proxy password", "Proxy address"},
		{[]string{"Remote MCP servers", "docs", "[Add MCP account]"}, "", "MCP credential", "MCP authentication"},
	} {
		m := menu(t, fixture(t), tc.server, "", tc.path...)
		focusOn(t, m, tc.secret)
		value := secretEntry(t, m, "synthetic-input-secret")
		focusOn(t, m, tc.changed)
		m.Update(tea.PasteMsg{Content: "x"})
		if !wiped(value) {
			t.Fatalf("%s was kept after %s changed", tc.secret, tc.changed)
		}
	}
}

// afterImport runs a step once the real import has finished.
type afterImport struct {
	*backend
	then func() error
}

func (b afterImport) Edit(edit func(*vault.Vault) error) error {
	err := b.backend.Edit(edit)
	if after := b.then(); err == nil {
		err = after
	}
	return err
}

func TestKeyWarningAndRefusalComeFromTheImportNotFromASecondRead(t *testing.T) {
	sealed := func(t *testing.T) []byte {
		data, err := os.ReadFile(writeKey(t, keyPhrase))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for name, tc := range map[string]struct {
		content []byte // replaces the generated unencrypted key
		save    error
		want    error // key reason expected in the result
		replace bool  // otherwise the source disappears
	}{
		"warning survives a removed source":  {},
		"warning survives a replaced source": {replace: true},
		"save error survives":                {save: syntheticFailure},
		"refusal survives":                   {content: []byte("synthetic-not-a-key"), want: owneredit.ErrKeyFormat},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeKey(t, "")
			if tc.content != nil {
				if err := os.WriteFile(path, tc.content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var replacement []byte
			if tc.replace {
				replacement = sealed(t)
			}
			b := afterImport{fixture(t), func() error {
				if replacement != nil {
					return errors.Join(os.WriteFile(path, replacement, 0600), tc.save)
				}
				return errors.Join(os.Remove(path), tc.save)
			}}
			request, err := ownercommand.Parse([]string{"add-account", "--server", "production", "--account", "second", "--login", "second", "--key-file", path}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			m := ownertui.New(context.Background(), b)
			if err := m.ConfigureCommand(request); err != nil {
				t.Fatal(err)
			}
			apply(t, m, nil)
			result := m.CommandResult()
			var reason owneredit.KeyError
			switch {
			case tc.want != nil:
				if !errors.Is(result, tc.want) || m.Notice() != "" {
					t.Fatalf("refusal = %v", result)
				}
			case tc.save != nil:
				if !errors.Is(result, ownercommand.ErrOperation) || errors.As(result, &reason) || m.Notice() != "" {
					t.Fatalf("save failure = %v", result)
				}
			default:
				if result != nil || m.Notice() != owneredit.UnencryptedKeyNotice {
					t.Fatalf("result = %v, notice = %q", result, m.Notice())
				}
			}
		})
	}
}

func TestDirectoryChangeAcceptsOnlyANonEmptyTrailingPassphrase(t *testing.T) {
	fields := func(extra ...string) [][]byte {
		out := [][]byte{[]byte("main"), []byte("deploy"), []byte("key"), nil, []byte("both")}
		for _, value := range extra {
			out = append(out, []byte(value))
		}
		return out
	}
	for name, tc := range map[string]struct {
		fields [][]byte
		valid  bool
	}{
		"without":  {fields(), true},
		"with":     {fields("synthetic"), true},
		"empty":    {fields(""), false},
		"too many": {fields("synthetic", "synthetic"), false},
	} {
		change := owneredit.Change{Action: "edit-account", Fields: tc.fields}
		if change.Valid() != tc.valid {
			t.Fatalf("%s: Valid()=%t", name, change.Valid())
		}
	}
}

func TestWeakSecretWarningIsShownWithoutBlocking(t *testing.T) {
	for value, weak := range map[string]bool{"abc": true, "aaaaaaaaaaaaaaaa": true, "918273645019": true, "my-Password-2026!": true, "q7#Vd2!mZx9&Lp4w": false} {
		b := fixture(t)
		m := command(t, b, "add-secret", "--scope", "global", "--name", "new-token")
		secretEntry(t, m, value)
		view := m.View().Content
		if strings.Contains(view, "WARNING: short or easily guessed") != weak || strings.Contains(view, value) {
			t.Fatalf("unexpected warning state for a synthetic case (want %t)", weak)
		}
		apply(t, m, nil)
		if m.CommandResult() != nil || len(b.changes) != 1 {
			t.Fatal("warning blocked saving")
		}
	}
}

func TestCommandTraceCollapsesHiddenAndBusyInput(t *testing.T) {
	ownertui.TraceTextClasses(true)
	defer ownertui.TraceTextClasses(false)
	m := command(t, fixture(t), "add-secret", "--scope", "global", "--name", "new-token")
	typed := []tea.KeyPressMsg{{Code: 'A', Text: "A"}, {Code: '1', Text: "1"}, {Code: ' ', Text: " "}, {Code: tea.KeyBackspace}, {Code: tea.KeyLeftShift, Mod: tea.ModShift}}
	send := func() {
		for _, press := range typed {
			m.Update(press)
		}
		m.Update(tea.PasteMsg{Content: "synthetic"})
	}
	send()
	key(m, 9)
	key(m, 13) // Apply; the operation is never run, so the form stays busy.
	send()
	var incomplete ownercommand.IncompleteError
	if !errors.As(m.CommandResult(), &incomplete) {
		t.Fatal("unfinished command lost its trace")
	}
	var names []string
	for _, event := range strings.Split(incomplete.Trace, ",") {
		name, _, _ := strings.Cut(event, "@")
		names = append(names, name)
	}
	if got := strings.Join(names, ","); got != "hidden-input,tab,enter,hidden-input" {
		t.Fatalf("trace = %q", got)
	}
}

// A second Enter used to open a second hidden read, which then blocked the exit
// requested by the first one.
func TestKeysAreIgnoredUntilTheHiddenReadReturns(t *testing.T) {
	b := fixture(t)
	m := command(t, b, "add-account", "--server", "production", "--account", "second", "--login", "second", "--auth", "password")
	focusOn(t, m, "Credential")
	if key(m, tea.KeyEnter) == nil {
		t.Fatal("Enter did not open the hidden read")
	}
	for _, code := range []rune{tea.KeyEnter, tea.KeyTab, tea.KeyEsc} {
		if key(m, code) != nil || !strings.HasPrefix(selected(m), "Credential: ") {
			t.Fatalf("key %d was handled while the hidden read was open", code)
		}
	}
}
