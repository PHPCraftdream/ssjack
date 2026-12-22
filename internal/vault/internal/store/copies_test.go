package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopiesAreExactlyNamedRegularFilesOfThisDatabase(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "vault.ssjack.ktav")
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(name, []byte("synthetic ciphertext"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]bool{}
	for _, label := range []string{"approval-snapshot", "jack-binding-snapshot", "snapshot", "before-restore", "before-upgrade", "rotation-0123456789abcdef0123456789abcdef", "new-key", "new-key-prod.example"} {
		name, err := RecoveryPath(database, label)
		if err != nil {
			t.Fatal(err)
		}
		write(name)
		want[name] = true
	}
	foreign, err := RecoveryPath(filepath.Join(dir, "other.ssjack.ktav"), "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := RecoveryPath(database, "manual")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := RecoveryPath(database, "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{database, foreign, unknown, database + ".snapshot-notes.ssjack.ktav"} {
		write(name)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	copies, err := ListCopies(database)
	if err != nil || len(copies) != len(want) {
		t.Fatalf("listed %d copies, want %d: %v", len(copies), len(want), err)
	}
	for _, c := range copies {
		if !want[c.Path] {
			t.Fatalf("foreign file listed: %s", c.Path)
		}
	}
	changed := copies[0]
	if err := os.WriteFile(changed.Path, []byte("replaced after listing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCopy(changed); err == nil {
		t.Fatal("changed copy was removed")
	}
	if _, err := os.Lstat(changed.Path); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCopy(copies[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(copies[1].Path); !os.IsNotExist(err) {
		t.Fatal("unchanged copy was retained")
	}
	if err := RemoveCopy(Copy{Path: database}); err == nil {
		t.Fatal("unlisted file was removed")
	}
}
