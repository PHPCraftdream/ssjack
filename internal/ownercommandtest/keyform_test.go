package ownercommands

import (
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
