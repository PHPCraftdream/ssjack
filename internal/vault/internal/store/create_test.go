package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/ownerpublication"
)

// failingFile fails at one step after it has written half of the data.
type failingFile struct {
	stageFile
	step string
}

var errSynthetic = errors.New("synthetic disk failure")

func (f *failingFile) Write(data []byte) (int, error) {
	if f.step == "write" {
		n, _ := f.stageFile.Write(data[:len(data)/2])
		return n, errSynthetic
	}
	return f.stageFile.Write(data)
}

func (f *failingFile) Sync() error {
	if f.step == "sync" {
		return errSynthetic
	}
	return f.stageFile.Sync()
}

func (f *failingFile) Close() error {
	err := f.stageFile.Close()
	if f.step == "close" {
		return errSynthetic
	}
	return err
}

func failAt(t *testing.T, target *func(string) (stageFile, error), step string) (restore func()) {
	t.Helper()
	original := *target
	*target = func(path string) (stageFile, error) {
		file, err := original(path)
		if err != nil {
			return nil, err
		}
		return &failingFile{file, step}, nil
	}
	restore = func() { *target = original }
	t.Cleanup(restore)
	return restore
}

func requireOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(names) {
		t.Fatalf("directory holds %v, want %v: %v", entries, names, err)
	}
	for i, name := range names {
		if entries[i].Name() != name {
			t.Fatalf("directory holds %v, want %v", entries, names)
		}
	}
}

func TestFailedCreationLeavesNothingAndCanBeRepeated(t *testing.T) {
	for _, atomic := range []bool{true, false} {
		for _, step := range []string{"write", "sync", "close"} {
			t.Run(fmt.Sprintf("atomic=%t/%s", atomic, step), func(t *testing.T) {
				target := &openStage
				if !atomic {
					target = &openNew
					publishNew = func(string, string) error { return ownerpublication.ErrCreateUnsupported }
					t.Cleanup(func() { publishNew = ownerpublication.Create })
				}
				restore := failAt(t, target, step)
				dir := t.TempDir()
				path, data := filepath.Join(dir, "vault"), []byte("synthetic encrypted bytes")
				if err := Commit(path, data, nil); !errors.Is(err, errSynthetic) {
					t.Fatalf("creation error = %v", err)
				}
				requireOnly(t, dir)
				restore()
				if err := Commit(path, data, nil); err != nil {
					t.Fatal("repeated creation failed:", err)
				}
				requireOnly(t, dir, "vault")
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
					t.Fatal("repeated creation stored other bytes")
				}
			})
		}
	}
}

func TestCreationPreservesAFileThatAppearsMeanwhile(t *testing.T) {
	for _, atomic := range []bool{true, false} {
		dir := t.TempDir()
		path, foreign := filepath.Join(dir, "vault"), []byte("written by someone else")
		publishNew = func(source, destination string) error {
			if err := os.WriteFile(destination, foreign, 0600); err != nil {
				t.Fatal(err)
			}
			if !atomic {
				return ownerpublication.ErrCreateUnsupported
			}
			return ownerpublication.Create(source, destination)
		}
		t.Cleanup(func() { publishNew = ownerpublication.Create })
		if err := Commit(path, []byte("synthetic encrypted bytes"), nil); !errors.Is(err, os.ErrExist) {
			t.Fatalf("atomic=%t: creation error = %v", atomic, err)
		}
		requireOnly(t, dir, "vault")
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
			t.Fatalf("atomic=%t: the other file was changed", atomic)
		}
	}
}

func TestPruneRecoveryRemovesOnlyTheOldestAutomaticCopies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.ssjack.ktav")
	now := time.Now()
	write := func(name string, age time.Duration) string {
		t.Helper()
		if err := os.WriteFile(name, []byte("synthetic ciphertext"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return name
	}
	automatic := func(label string, age time.Duration) string {
		t.Helper()
		name, err := RecoveryPath(path, label)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, age)
	}
	manual := write(path+".approval-snapshot-manual.ssjack.ktav", 1000*time.Hour)
	other := automatic("jack-binding-snapshot", 1000*time.Hour)
	oldest, middle, newest := automatic("approval-snapshot", 3*time.Hour), automatic("approval-snapshot", 2*time.Hour), automatic("approval-snapshot", -time.Hour)
	created := automatic("approval-snapshot", 4*time.Hour) // a clock that went back must not cost the new copy
	if err := PruneRecovery(path, "approval-snapshot", created, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(oldest); !os.IsNotExist(err) {
		t.Fatal("the oldest automatic copy was kept")
	}
	for _, name := range []string{manual, other, middle, newest, created} {
		if _, err := os.Lstat(name); err != nil {
			t.Fatal("a file outside the limit was removed:", err)
		}
	}
}
