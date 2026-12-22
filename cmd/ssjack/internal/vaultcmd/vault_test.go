package vaultcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// Test-only export of the private argument validator so the external
// vaultcmd_test package can assert the original combined TestVaultArguments
// table, including the CLI-level routing cases from cmd/ssjack/internal/cli.
var ValidateVaultArgs = validateVaultArgs

func TestPlaintextImportDoesNotModifySource(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	original := pem.EncodeToMemory(block)
	path := filepath.Join(t.TempDir(), "input-key")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	imported, err := readImportedPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(imported)
	signer, err := ssh.ParsePrivateKey(imported)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil || !bytes.Equal(public.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatal("plaintext source identity changed")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, original) {
		t.Fatal("source key file was modified")
	}
}

func TestKeyFileErrorsNeverEchoTheTypedPath(t *testing.T) {
	typed := filepath.Join(t.TempDir(), "synthetic-mistyped-passphrase")
	for path, reason := range map[string]string{typed: "not found", filepath.Dir(typed): "not a regular file", typed + "\x00": "could not be opened"} {
		_, err := readImportedPrivate(path)
		if err == nil || !strings.Contains(err.Error(), reason) || strings.Contains(err.Error(), filepath.Base(filepath.Dir(typed))) || strings.Contains(err.Error(), "synthetic-mistyped") {
			t.Fatalf("want fixed %q error without the path, got %v", reason, err)
		}
	}
}

func TestOldCopiesAreRemovedOnlyAfterExactConfirmation(t *testing.T) {
	database := filepath.Join(t.TempDir(), "vault.ssjack.ktav")
	id := strings.Repeat("ab", 16)
	create := func(label string) string {
		t.Helper()
		name, err := vault.RecoveryPath(database, label)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("synthetic ciphertext"), 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	plain, rotation, recovery := create("approval-snapshot"), create("rotation-"+id), create("new-key-main")
	journal := &vault.RotationJournal{ID: id, Phase: vault.RotationArchived, RecoveryPath: rotation}
	for _, answer := range []string{"", "delete", "yes", "DELETE"} {
		var output bytes.Buffer
		err := offerCopyRemoval(context.Background(), &output, database, journal, func(string) ([]byte, error) { return []byte(answer), nil })
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{plain, rotation, recovery} {
			_, err := os.Lstat(name)
			if removed := os.IsNotExist(err); removed != (answer == "DELETE" && name == plain) {
				t.Fatalf("answer %q: removed=%t for %s", answer, removed, filepath.Base(name))
			}
		}
		if !strings.Contains(output.String(), "application-store passphrase") {
			t.Fatal("compromise advice is missing")
		}
	}
}

func TestGitCheckoutWarning(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "project", ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "project", ".ssh", "credentials.ssjack.ktav")
	if err := os.Mkdir(filepath.Join(root, "project", ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	warnGitCheckout(&output, path)
	if !strings.Contains(output.String(), "/.ssh/credentials.ssjack.ktav\n") {
		t.Fatalf("missing ignore line: %q", output.String())
	}
	if entries, err := os.ReadDir(filepath.Join(root, "project")); err != nil || len(entries) != 2 {
		t.Fatal("warning changed the project")
	}
}
