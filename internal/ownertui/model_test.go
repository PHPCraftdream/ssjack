package ownertui

import (
	"bytes"
	tea "charm.land/bubbletea/v2"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/PHPCraftdream/ssjack/internal/application/discovery"
	"github.com/PHPCraftdream/ssjack/internal/flakediag"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerjackflow"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownertui/internal/approvals"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"github.com/PHPCraftdream/ssjack/tests/fixtures/terminalmodel"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBackend struct {
	backend                             // Unused fake methods intentionally panic.
	metadata                            vault.DirectoryMetadata
	path                                string
	vaultFile                           string
	editFn                              func(func(*vault.Vault) error) error
	approvalVault                       *vault.Vault
	status                              ownerdb.Status
	closeErr                            error
	snapshotErr                         error
	snapshots                           int
	snapshotBytes                       []byte
	change                              vault.OwnerChange
	exportRequest                       ownerdb.ExportRequest
	imp                                 ownerdb.ImportStatus
	calls                               []string // import calls in order
	args                                []string // InspectImport's path and password, in call order
	approveOps, revokeOps               int
	changes                             []ownerpacket.ApprovalChange
	edits, submissions, closes, exports int
	mu                                  sync.Mutex // Guards import state and hooks in Program tests.
	on                                  map[string]func(*fakeBackend)
}

func (b *fakeBackend) Metadata() (vault.DirectoryMetadata, error) { return b.metadata, nil }
func (b *fakeBackend) SnapshotVault() (string, error) {
	if b.snapshotErr != nil {
		return "", b.snapshotErr
	}
	data, err := os.ReadFile(b.path)
	if err != nil {
		return "", err
	}
	b.snapshotBytes = append([]byte(nil), data...)
	b.snapshots++
	return b.path, nil
}
func (b *fakeBackend) Status() ownerdb.Status { return b.status }
func (b *fakeBackend) ApproveApplication(c ownerpacket.ApprovalChange) error {
	b.approveOps++
	b.changes = append(b.changes, c)
	if b.approvalVault == nil {
		return errors.New("vault_unavailable")
	}
	if err := b.approvalVault.ApproveApplication(vault.Approval{Name: c.ApplicationName, Path: c.ApplicationPath, Hash: c.ReviewedHash}, c.ReplacesHash); err != nil {
		return err
	}
	records, err := vault.ListApplicationApprovals(b.approvalVault)
	if err == nil {
		b.metadata.Approvals = records
	}
	return nil
}
func (b *fakeBackend) RevokeApplication(c ownerpacket.ApprovalChange) error {
	b.revokeOps++
	b.changes = append(b.changes, c)
	if b.approvalVault == nil {
		return errors.New("vault_unavailable")
	}
	if err := b.approvalVault.RevokeApplication(c.ApplicationName); err != nil {
		return err
	}
	records, err := vault.ListApplicationApprovals(b.approvalVault)
	if err == nil {
		b.metadata.Approvals = records
	}
	return nil
}
func (b *fakeBackend) Edit(edit func(*vault.Vault) error) error {
	b.edits++
	if b.editFn != nil {
		return b.editFn(edit)
	}
	return nil
}
func (b *fakeBackend) Submit(change vault.OwnerChange) error {
	b.submissions, b.change = b.submissions+1, change
	b.change.Value = append([]byte(nil), change.Value...)
	return nil
}
func (b *fakeBackend) Export(request ownerdb.ExportRequest) error {
	b.exports, b.exportRequest = b.exports+1, request
	return nil
}
func (b *fakeBackend) Flush(context.Context) error { return nil }
func (b *fakeBackend) Close(context.Context) error { b.closes++; return b.closeErr }
func (b *fakeBackend) InspectImport(path string, password []byte) error {
	return b.record("inspect", path, string(password)) // copy now: the form wipes its buffer
}
func (b *fakeBackend) ImportStatus() ownerdb.ImportStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.imp
}
func (b *fakeBackend) ConfirmImport() error { return b.record("confirm") }
func (b *fakeBackend) ResumeImport() error  { return b.record("resume") }
func (b *fakeBackend) AbortImport() error   { return b.record("abort") }
func (b *fakeBackend) record(name string, args ...string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls, b.args = append(b.calls, name), append(b.args, args...)
	if hook := b.on[name]; hook != nil {
		hook(b)
	}
	return nil
}
func testModel(b *fakeBackend) *Model {
	return &Model{ctx: context.Background(), backend: b, metadata: b.metadata, ready: true, height: 24}
}
func zeroed(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }
func check(t *testing.T, bad bool, msg any) {
	t.Helper()
	if bad {
		t.Fatal(msg)
	}
}
func must(t *testing.T, err error) { t.Helper(); check(t, err != nil, err) }

func putApprovalDescriptor(t *testing.T, root string) string {
	t.Helper()
	child := filepath.Join(root, "svc-a")
	if err := os.MkdirAll(filepath.Join(child, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if err := os.WriteFile(filepath.Join(child, "bin", "tool"+suffix), []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	descriptor := `{"format":"ssjack-app-v1","name":"service-a","launch":{"executable":"bin/tool` + suffix + `"}}`
	if err := os.WriteFile(filepath.Join(child, "ssjack-app.json"), []byte(descriptor), 0o600); err != nil {
		t.Fatal(err)
	}
	return child
}

func approvalFixture(t *testing.T, b *fakeBackend, withRecord bool) (*Model, string) {
	t.Helper()
	root := t.TempDir()
	child := putApprovalDescriptor(t, root)
	previous, err := os.Getwd()
	must(t, err)
	must(t, os.Chdir(root))
	t.Cleanup(func() { _ = os.Chdir(previous) })
	m := testModel(b)
	if withRecord {
		m.metadata.Approvals = []vault.Approval{{Name: "metadata-only", Path: filepath.Join(root, "recorded"), Hash: strings.Repeat("a", 64)}}
	}
	m.push(location{screen: approvalsScreen})
	return m, child
}

func selectApprovalRow(t *testing.T, m *Model, name string) {
	t.Helper()
	entries := m.approvals.Entries()
	for i := 0; i <= len(entries); i++ {
		cursor := m.approvals.Cursor()
		if cursor >= 0 && cursor < len(entries) {
			entry := entries[cursor]
			if entry.Name == fmt.Sprintf("%q", name) || entry.Record.Name == name {
				return
			}
		}
		press(m, tea.KeyDown)
	}
	rows := make([]string, len(entries))
	for i, entry := range entries {
		rows[i] = entry.Name
		if entry.Record.Name != "" {
			rows[i] = entry.Record.Name
		}
		if entry.Status == approvals.StatusUnsafe {
			rows[i] = entry.Reason + ":" + entry.DisplayPath
		}
	}
	t.Fatalf("approval row %q not found; rows=%v", name, rows)
}
func completeApprovalCmd(t *testing.T, m *Model, cmd tea.Cmd) tea.Msg {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected asynchronous approval command")
	}
	msg := cmd()
	m.Update(msg)
	return msg
}
func realApprovalBackend(t *testing.T, metadata vault.DirectoryMetadata) *fakeBackend {
	t.Helper()
	path := filepath.Join(t.TempDir(), "owner-vault")
	password := []byte("approval-test-password")
	v := vault.NewDirectory()
	must(t, vault.CreateWithRecords(context.Background(), path, v, password))
	v, err := vault.Load(path, password)
	must(t, err)
	b := &fakeBackend{metadata: metadata, path: path, vaultFile: path, approvalVault: v}
	return b
}
func approvalSnapshots(t *testing.T, path string) []string {
	t.Helper()
	matches, err := filepath.Glob(path + ".approval-snapshot-*-*.ssjack.ktav")
	must(t, err)
	return matches
}

func rewriteApprovalDescriptor(t *testing.T, child string) {
	t.Helper()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if err := os.WriteFile(filepath.Join(child, "bin", "tool2"+suffix), []byte("fixture-two"), 0o700); err != nil {
		t.Fatal(err)
	}
	descriptor := `{"format":"ssjack-app-v1","name":"service-a","launch":{"executable":"bin/tool2` + suffix + `"}}`
	if err := os.WriteFile(filepath.Join(child, "ssjack-app.json"), []byte(descriptor), 0o600); err != nil {
		t.Fatal(err)
	}
}

func refreshApprovals(m *Model) {
	m.approvals.SetRecords(m.metadata.Approvals)
	m.approvals.Refresh()
}

func TestApprovalsModelFlows(t *testing.T) {
	sharedBackend := realApprovalBackend(t, vault.DirectoryMetadata{})
	sharedEditFn := sharedBackend.editFn
	resetShared := func() *fakeBackend {
		for _, record := range sharedBackend.approvalVault.Approvals {
			_ = sharedBackend.approvalVault.RevokeApplication(record.Name)
		}
		sharedBackend.metadata.Approvals = nil
		sharedBackend.approveOps, sharedBackend.revokeOps = 0, 0
		sharedBackend.changes = nil
		sharedBackend.edits, sharedBackend.snapshots = 0, 0
		sharedBackend.snapshotBytes = nil
		sharedBackend.snapshotErr = nil
		sharedBackend.editFn = sharedEditFn
		return sharedBackend
	}
	t.Run("renders candidates without default selection", func(t *testing.T) {
		m, _ := approvalFixture(t, &fakeBackend{}, true)
		view := m.View().Content
		if !strings.Contains(view, `candidate name="service-a"`) || strings.Contains(view, "> ") {
			t.Fatalf("view did not render an unselected quoted candidate: %q", view)
		}
	})
	t.Run("approve writes without snapshot", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		msg := completeApprovalCmd(t, m, press(m, 13))
		canonical := discovery.Scan(filepath.Dir(child)).Candidates[0].CanonicalPath
		reviewedHash := hex.EncodeToString(discovery.Scan(filepath.Dir(child)).Candidates[0].Fingerprint[:])
		wantApprove := ownerpacket.ApprovalChange{ApplicationName: "service-a", ApplicationPath: canonical, ReviewedHash: reviewedHash, ReplacesHash: ""}
		if _, ok := msg.(operationMsg); !ok || b.approveOps != 1 || len(b.changes) != 1 || b.changes[0] != wantApprove || b.edits != 0 {
			t.Fatalf("approveOps=%d changes=%+v want=%+v edits=%d", b.approveOps, b.changes, wantApprove, b.edits)
		}
		paths := approvalSnapshots(t, b.path)
		if len(paths) != 0 || b.snapshots != 0 {
			t.Fatalf("approval menu snapshot count=%d files=%v", b.snapshots, paths)
		}
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		if len(records) != 1 || records[0].Name != "service-a" || records[0].Path != canonical || records[0].Hash != reviewedHash {
			t.Fatalf("approval record=%+v", records)
		}
		if _, err := hex.DecodeString(records[0].Hash); err != nil {
			t.Fatalf("approval hash is not hex: %q", records[0].Hash)
		}
		reviewedHash = records[0].Hash
		_, refresh := m.Update(operationMsg{action: "approvals"})
		if refresh != nil {
			msg := refresh()
			m.Update(msg)
		}
		selectApprovalRow(t, m, "service-a")
		press(m, 'x')
		msg = completeApprovalCmd(t, m, press(m, 13))
		if _, ok := msg.(operationMsg); !ok || b.revokeOps != 1 || len(b.changes) != 2 || b.changes[1] != (ownerpacket.ApprovalChange{ApplicationName: "service-a", ReviewedHash: reviewedHash, ReplacesHash: reviewedHash}) || b.edits != 0 || b.snapshots != 0 {
			t.Fatalf("revoke message=%T revokeOps=%d edits=%d snapshots=%d", msg, b.revokeOps, b.edits, b.snapshots)
		}
		if got := approvalSnapshots(t, b.path); len(got) != 0 || b.snapshots != 0 {
			t.Fatalf("approval menu created a snapshot: files=%v snapshots=%d", got, b.snapshots)
		}
		v = b.approvalVault
		must(t, err)
		records, err = vault.ListApplicationApprovals(v)
		must(t, err)
		if len(records) != 0 {
			t.Fatalf("revoked approvals remain: %v", records)
		}
	})
	t.Run("reject is session-local and renders rejected", func(t *testing.T) {
		b := &fakeBackend{}
		m, _ := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'r')
		if cmd := press(m, 13); cmd != nil || b.edits != 0 || len(approvalSnapshots(t, b.path)) != 0 {
			t.Fatal("reject wrote through backend or created a snapshot")
		}
		m.approvals.Refresh()
		if !strings.Contains(m.View().Content, "rejected") {
			t.Fatalf("rejected status missing: %q", m.View().Content)
		}
	})
	t.Run("requires explicit selection", func(t *testing.T) {
		b := resetShared()
		m, _ := approvalFixture(t, b, false)
		press(m, 'a')
		if cmd := press(m, 13); cmd != nil || b.edits != 0 || len(approvalSnapshots(t, b.path)) != 0 {
			t.Fatal("unselected approve caused backend or snapshot effects")
		}
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		if len(records) != 0 {
			t.Fatalf("unselected approve wrote records: %v", records)
		}
	})
	t.Run("cancel clears armed approval", func(t *testing.T) {
		b := resetShared()
		m, _ := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		press(m, 27)
		if cmd := press(m, 13); cmd != nil || b.edits != 0 || len(approvalSnapshots(t, b.path)) != 0 {
			t.Fatal("cancelled approval caused write effects")
		}
	})
	t.Run("menu writes directly without snapshot or edit", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		completeApprovalCmd(t, m, press(m, 13))
		if b.approveOps != 1 || b.edits != 0 || b.snapshots != 0 || len(b.changes) != 1 {
			t.Fatalf("approve calls=%d changes=%+v edits=%d snapshots=%d", b.approveOps, b.changes, b.edits, b.snapshots)
		}
		canonical := discovery.Scan(filepath.Dir(child)).Candidates[0].CanonicalPath
		reviewedHash := hex.EncodeToString(discovery.Scan(filepath.Dir(child)).Candidates[0].Fingerprint[:])
		want := ownerpacket.ApprovalChange{ApplicationName: "service-a", ApplicationPath: canonical, ReviewedHash: reviewedHash, ReplacesHash: ""}
		if b.changes[0] != want || b.edits != 0 || b.snapshots != 0 {
			t.Fatalf("direct change=%+v want=%+v edits=%d snapshots=%d", b.changes[0], want, b.edits, b.snapshots)
		}
	})
	t.Run("arm then changed scan refuses confirmation", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		rewriteApprovalDescriptor(t, child)
		m.approvals.SetRecords(m.metadata.Approvals)
		m.approvals.Refresh()
		if cmd := press(m, 13); cmd != nil || b.approveOps != 0 || b.revokeOps != 0 || b.edits != 0 || b.snapshots != 0 || m.approvals.Message() != "review_stale" {
			t.Fatalf("cmd=%v approveOps=%d revokeOps=%d edits=%d snapshots=%d message=%q", cmd != nil, b.approveOps, b.revokeOps, b.edits, b.snapshots, m.approvals.Message())
		}
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		if len(records) != 0 {
			t.Fatalf("stale scan wrote records: %v", records)
		}
	})
	t.Run("arm then changed stored hash refuses", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		completeApprovalCmd(t, m, press(m, 13))
		rewriteApprovalDescriptor(t, child)
		m.metadata.Approvals = append([]vault.Approval(nil), b.metadata.Approvals...)
		refreshApprovals(m)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		m.metadata.Approvals[0].Hash = strings.Repeat("b", 64)
		refreshApprovals(m)
		if cmd := press(m, 13); cmd != nil || b.approveOps != 1 || m.approvals.Message() != "review_stale" || len(b.changes) != 1 {
			t.Fatalf("cmd=%v approveOps=%d changes=%+v message=%q", cmd != nil, b.approveOps, b.changes, m.approvals.Message())
		}
		v := b.approvalVault
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		if len(records) != 1 || records[0].Name != "service-a" || records[0].Hash != b.changes[0].ReviewedHash {
			t.Fatalf("stale approve changed vault records: %+v", records)
		}
	})
	t.Run("arm unchanged refresh stays confirmable", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		refreshApprovals(m)
		completeApprovalCmd(t, m, press(m, 13))
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		canonical := discovery.Scan(filepath.Dir(child)).Candidates[0].CanonicalPath
		reviewedHash := hex.EncodeToString(discovery.Scan(filepath.Dir(child)).Candidates[0].Fingerprint[:])
		wantChange := ownerpacket.ApprovalChange{ApplicationName: "service-a", ApplicationPath: canonical, ReviewedHash: reviewedHash}
		if b.approveOps != 1 || len(b.changes) != 1 || b.changes[0] != wantChange || len(records) != 1 || records[0].Name != "service-a" || records[0].Path != canonical || records[0].Hash != reviewedHash {
			t.Fatalf("approveOps=%d records=%+v", b.approveOps, records)
		}
		if _, err := hex.DecodeString(records[0].Hash); err != nil {
			t.Fatalf("hash=%q", records[0].Hash)
		}
	})
	t.Run("reordered armed candidate stays pinned through confirm", func(t *testing.T) {
		b := resetShared()
		m, first := approvalFixture(t, b, false)
		root := filepath.Dir(first)
		second := filepath.Join(root, "svc-b")
		if err := os.MkdirAll(filepath.Join(second, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		suffix := ""
		if runtime.GOOS == "windows" {
			suffix = ".exe"
		}
		if err := os.WriteFile(filepath.Join(second, "bin", "tool"+suffix), []byte("fixture-b"), 0o700); err != nil {
			t.Fatal(err)
		}
		descriptor := `{"format":"ssjack-app-v1","name":"service-b","launch":{"executable":"bin/tool` + suffix + `"}}`
		if err := os.WriteFile(filepath.Join(second, "ssjack-app.json"), []byte(descriptor), 0o600); err != nil {
			t.Fatal(err)
		}
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		mut, ok := m.approvals.Pending()
		if !ok || mut.Name != "service-a" {
			t.Fatalf("armed mutation=%+v ok=%t", mut, ok)
		}
		reviewedHash := hex.EncodeToString(discovery.Scan(root).Candidates[0].Fingerprint[:])
		renamed := filepath.Join(root, "svc-z")
		if err := os.Rename(first, renamed); err != nil {
			t.Fatal(err)
		}
		refreshApprovals(m)
		entries := m.approvals.Entries()
		cursor := m.approvals.Cursor()
		refreshedPath := ""
		for _, candidate := range discovery.Scan(root).Candidates {
			if candidate.Name == "service-a" {
				refreshedPath = candidate.CanonicalPath
			}
		}
		mut, ok = m.approvals.Pending()
		if !ok || cursor < 0 || cursor >= len(entries) || entries[cursor].Name != `"service-a"` || entries[cursor].DisplayPath != `"svc-z"` || mut.Path != refreshedPath || mut.Hash != reviewedHash || !strings.Contains(m.View().Content, `> candidate name="service-a"`) {
			t.Fatalf("reviewed row not selected after reordering: mutation=%+v cursor=%d entries=%+v view=%q", mut, cursor, entries, m.View().Content)
		}
		msg := completeApprovalCmd(t, m, press(m, 13))
		if operation, ok := msg.(operationMsg); !ok || operation.err != nil {
			t.Fatalf("approval operation=%#v", msg)
		}
		if b.approveOps != 1 {
			t.Fatalf("approveOps=%d", b.approveOps)
		}
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		wantChange := ownerpacket.ApprovalChange{ApplicationName: "service-a", ApplicationPath: refreshedPath, ReviewedHash: reviewedHash}
		if len(records) != 1 || records[0].Name != "service-a" || records[0].Path != refreshedPath || records[0].Hash != reviewedHash || len(b.changes) != 1 || b.changes[0] != wantChange {
			t.Fatalf("records=%+v changes=%+v want=%+v", records, b.changes, wantChange)
		}
	})
	t.Run("unprintable record path never rendered", func(t *testing.T) {
		b := &fakeBackend{}
		root := t.TempDir()
		m := testModel(b)
		m.approvalCWD = root
		m.approvals = approvals.New(nil, root)
		m.metadata.Approvals = []vault.Approval{{Name: "unsafe\x02name", Path: filepath.Join(root, "bad\x01path"), Hash: strings.Repeat("a", 64)}}
		m.approvals.SetRecords(m.metadata.Approvals)
		m.approvals.Refresh()
		m.at = location{screen: approvalsScreen}
		view := m.View().Content
		if !strings.Contains(view, "path_unprintable") || !strings.Contains(view, "name_unprintable") || strings.ContainsRune(view, '\x01') || strings.ContainsRune(view, '\x02') {
			t.Fatalf("unsafe path rendering: %q", view)
		}
	})
	t.Run("outside record shows fixed marker", func(t *testing.T) {
		root, outside := t.TempDir(), t.TempDir()
		m := testModel(&fakeBackend{})
		m.approvalCWD = root
		m.approvals = approvals.New(nil, root)
		m.metadata.Approvals = []vault.Approval{{Name: "outside", Path: filepath.Join(outside, "app"), Hash: strings.Repeat("a", 64)}}
		m.approvals.SetRecords(m.metadata.Approvals)
		m.approvals.Refresh()
		m.at = location{screen: approvalsScreen}
		view := m.View().Content
		if !strings.Contains(view, "outside_working_folder") || strings.Contains(view, outside) {
			t.Fatalf("outside record rendering: %q", view)
		}
	})
	t.Run("revoke of an outside record works", func(t *testing.T) {
		b := resetShared()
		m, child := approvalFixture(t, b, false)
		selectApprovalRow(t, m, "service-a")
		press(m, 'a')
		completeApprovalCmd(t, m, press(m, 13))
		v := b.approvalVault
		must(t, vault.SaveUnlocked(context.Background(), b.path, v))
		records, err := vault.ListApplicationApprovals(v)
		must(t, err)
		root := t.TempDir()
		m.approvalCWD = root
		m.approvals = approvals.New(nil, root)
		m.metadata.Approvals = records
		refreshApprovals(m)
		entries := m.approvals.Entries()
		found := false
		for _, entry := range entries {
			if entry.Record.Name == records[0].Name {
				found = entry.OutsideWorkdir
			}
		}
		if !found {
			t.Fatalf("record %q was not unmatched outside the scan root: %+v", records[0].Name, entries)
		}
		selectApprovalRow(t, m, records[0].Name)
		press(m, 'x')
		completeApprovalCmd(t, m, press(m, 13))
		v = b.approvalVault
		records, err = vault.ListApplicationApprovals(v)
		must(t, err)
		if b.approveOps != 1 || b.revokeOps != 1 || len(records) != 0 {
			t.Fatalf("approveOps=%d revokeOps=%d remaining=%v child=%s", b.approveOps, b.revokeOps, records, child)
		}
	})
}
func fill(m *Model, texts ...string) {
	for i, text := range texts {
		m.form.fields[i].value = []byte(text)
	}
}
func open(m *Model, action string, texts ...string) { m.openForm(action); fill(m, texts...) }
func TestTeaFormsKeepSecretsOwnedAndHiddenRefreshAndCloseStaySafeAndDirectoryFormsKeepAccounts(t *testing.T) {
	b := &fakeBackend{}
	m := testModel(b)
	open(m, "add-secret", "", "synthetic-hidden")
	owned := m.form.fields[1].value
	m.Update(tea.KeyPressMsg{Code: 27})
	check(t, m.form != nil || b.edits != 0 || b.submissions != 0 || m.at.screen != databaseScreen || !zeroed(owned), "Escape did not cancel the form without effects, or cancel retained secret bytes")
	open(m, "add-secret", "token", "synthetic-hidden")
	owned = m.form.fields[1].value
	m.form.focus = len(m.form.fields)
	_, cmd := m.Update(tea.KeyPressMsg{Code: 13})
	check(t, cmd == nil || b.submissions != 0 || !m.working || m.form != nil, "Apply executed synchronously or retained an editable form")
	m.Update(cmd())
	check(t, b.submissions != 1 || string(b.change.Value) != "synthetic-hidden" || m.working || !zeroed(owned), "Apply lost input, did not complete or retained secret bytes")
	b = &fakeBackend{status: ownerdb.Status{Err: errors.New("synthetic-error-secret")}}
	m = testModel(b)
	m.status = b.status
	open(m, "add-secret", "", "synthetic-hidden")
	view := m.View().Content
	check(t, strings.Contains(view, "synthetic-hidden") || strings.Contains(view, "synthetic-error-secret") || !strings.Contains(view, "ERROR") || !strings.Contains(view, "[Cancel]"), "view exposed private data or omitted actionable status or cancellation")
	m.form.focus, m.form.fields[1].value = 1, nil
	m.Update(tea.PasteMsg{Content: "synthetic-paste"})
	check(t, len(m.form.fields[1].value) != 0, "paste entered a secret field")
	m.Update(tea.PasteMsg{Content: "\x1b[31m"})
	check(t, len(m.form.fields[1].value) != 0, "terminal paste entered a secret field")
	m.back()
	m = testModel(&fakeBackend{})
	_, cmd = m.Update(tickMsg{})
	check(t, cmd == nil, "status refresh chain stopped")
	_, next := m.Update(cmd())
	check(t, next == nil, "refresh did not schedule its successor")
	_, extra := m.Update(operationMsg{})
	check(t, extra != nil, "operation completion started a duplicate polling chain")
	b = &fakeBackend{closeErr: errors.New("unsaved")}
	m = testModel(b)
	cmd = m.requestClose()
	_, next = m.Update(cmd())
	check(t, next != nil || b.closes != 1 || m.working || !strings.Contains(m.message, "Exit stopped"), "failed persistence allowed exit")
	v := vault.NewDirectory()
	defer v.Close()
	m = testModel(&fakeBackend{})
	open(m, "add-server", "production", "localhost:22", "main", "first", "password", "synthetic-first", "both", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAA"+strings.Repeat("A", 40)) // a syntactically valid all-zero ed25519 host key
	must(t, editDirectory(v, m.form))
	m.back()
	id, err := v.ServerID("production")
	must(t, err)
	m.at = location{screen: serverScreen, server: id}
	open(m, "add-account", "second", "another", "password", "synthetic-second", "human")
	must(t, editDirectory(v, m.form))
	check(t, editDirectory(v, m.form) == nil, "add silently overwrote an account")
	m.back()
	first, _ := v.AccountProfile(id, "main")
	second, _ := v.AccountProfile(id, "second")
	check(t, first == second || string(v.Targets[first].Password) != "synthetic-first" || string(v.Targets[second].Password) != "synthetic-second", "account form lost or shared another account's credentials")
	m.at = location{screen: accountScreen, server: id, account: "second"}
	open(m, "edit-account", "second", "changed", "password", "", "human")
	must(t, editDirectory(v, m.form))
	check(t, string(v.Targets[second].Password) != "synthetic-second" || v.Targets[second].User != "changed", "blank credential did not preserve selected account")
	m.form.fields[2].value = []byte("key")
	check(t, editDirectory(v, m.form) == nil, "authentication switch reused the wrong credential kind")
	check(t, editServer(v, id, "changed:2222", "invalid pin") == nil || v.Targets[first].Address != "localhost:22" || v.Targets[second].Address != "localhost:22", "invalid server edit partially changed accounts")
	must(t, editServer(v, id, "changed:2222", ""))
	check(t, v.Targets[first].Address != "changed:2222" || v.Targets[second].Address != "changed:2222" || string(v.Targets[first].Password) != "synthetic-first" || string(v.Targets[second].Password) != "synthetic-second", "server edit lost account metadata or credentials")
	m.back()
	m.at = location{screen: serverScreen, server: id}
	open(m, "edit-proxy", "socks5", "proxy.invalid:1080", "operator", "synthetic-proxy-private")
	owned = m.form.fields[3].value
	check(t, !m.form.fields[3].secret || strings.Contains(m.View().Content, "synthetic-proxy-private") || !strings.Contains(m.form.scopeLabel, "not encrypted"), "proxy form exposed authentication or omitted the wire warning")
	m.back()
	check(t, !zeroed(owned) || v.Targets[first].Proxy != nil, "cancelled proxy form retained credentials or changed the route")
	open(m, "edit-proxy", "socks5", "proxy.invalid:1080", "operator", "synthetic-proxy-private")
	must(t, editDirectory(v, m.form))
	check(t, v.Targets[first].Proxy.Type != "socks5" || v.Targets[second].Proxy.Address != "proxy.invalid:1080", "proxy form did not update all server accounts")
	m.back()
	open(m, "edit-proxy", "socks5", "proxy.invalid:1080", "operator", "")
	must(t, editDirectory(v, m.form))
	check(t, string(v.Targets[first].Proxy.Password) != "synthetic-proxy-private", "blank proxy password lost an unchanged credential")
	m.form.fields[1].value = []byte("other.invalid:1080")
	check(t, editDirectory(v, m.form) == nil || v.Targets[first].Proxy.Address != "proxy.invalid:1080", "proxy form silently sent an old password to a new endpoint")
	m.form.fields[0].value = []byte("direct")
	must(t, editDirectory(v, m.form))
	check(t, v.Targets[first].Proxy != nil || v.Targets[second].Proxy != nil, "direct mode left another account proxied")
	m.back()
}
func TestNavigationKeepsServerSecretScopesSeparateAndNamedStartupStaysScoped(t *testing.T) {
	metadata := vault.DirectoryMetadata{Secrets: map[string]vault.SecretBinding{
		"global": {Name: "token", Ref: "global-reference"},
		"first":  {Name: "token", ServerID: "first-server", Ref: "first-reference"},
		"second": {Name: "token", ServerID: "second-server", Ref: "second-reference"},
	}}
	for scope, want := range map[string]string{"": "global", "first-server": "first", "second-server": "second"} {
		items := navigation(location{screen: secretsScreen, server: scope}, metadata)
		count := map[bool]int{true: 4, false: 3}[scope == ""]
		check(t, len(items) != count || items[2].target.secret != want || items[2].target.server != scope, "navigation selected another server's secret or a global fallback")
	}
	b := &fakeBackend{metadata: vault.DirectoryMetadata{Servers: []vault.ServerMetadata{
		{ID: "first", Name: "production", Accounts: []vault.AccountMetadata{{Name: "deploy"}, {Name: "maintenance"}}},
		{ID: "second", Name: "other", Accounts: []vault.AccountMetadata{{Name: "deploy"}}},
	}}}
	m := testModel(b)
	must(t, m.Select("production", "maintenance"))
	check(t, m.at.server != "first" || m.at.account != "maintenance" || m.at.screen != accountScreen, "startup selection crossed the server/account scope")
	m.back()
	check(t, m.at.screen != serverScreen || m.at.server != "first", "selected account lost its parent server")
	m.back()
	m.back()
	before := m.at
	check(t, m.Select("missing", "deploy") == nil || m.at != before || m.Select("production", "missing") == nil || m.at != before, "unknown startup server or account silently fell back")
	check(t, m.Select("production", "") != nil || m.at.screen != serverScreen || b.edits != 0 || b.submissions != 0 || b.closes != 0, "interactive server selection did not expose its explicit account list, or startup selection performed a mutation")
}

type terminalBuffer = terminalmodel.Output

func waitOutput(t *testing.T, out *terminalBuffer, text string) {
	t.Helper()
	last := flakediag.WaitFor(t, "expected terminal output", 10*time.Second, func() (string, bool) {
		output := out.String()
		digest := sha256.Sum256([]byte(output))
		matched := strings.Contains(output, text)
		return fmt.Sprintf("matched=%t output length=%d sha256=%x", matched, len(output), digest), matched
	})
	if !strings.HasPrefix(last, "matched=true ") {
		t.Fatal("timed out waiting for expected terminal output")
	}
}

func waitRawOutput(t *testing.T, out *terminalBuffer, marker string) {
	t.Helper()
	last := flakediag.WaitFor(t, "expected raw terminal marker", 10*time.Second, func() (string, bool) {
		raw := out.Raw()
		digest := sha256.Sum256([]byte(raw))
		matched := strings.Contains(raw, marker)
		return fmt.Sprintf("matched=%t raw length=%d sha256=%x", matched, len(raw), digest), matched
	})
	if !strings.HasPrefix(last, "matched=true ") {
		t.Fatal("timed out waiting for expected raw terminal marker")
	}
}

func startProgram(t *testing.T, b *fakeBackend, secrets ...string) (*Model, *tea.Program, *terminalBuffer, func() string, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	model := testModel(b)
	release := make(chan struct{})
	if len(secrets) > 0 {
		model.SetSecretReader(func(int) ([]byte, error) {
			<-release
			return []byte(secrets[0]), nil
		})
	}
	model.ctx = ctx
	output := &terminalBuffer{}
	program := tea.NewProgram(terminalmodel.Capture(model, output), tea.WithContext(ctx), tea.WithInput(nil), tea.WithOutput(output), tea.WithWindowSize(100, 30), tea.WithEnvironment([]string{"TERM=dumb"}), tea.WithoutSignalHandler())
	done := make(chan error, 1)
	go func() { _, err := program.Run(); done <- err }()
	return model, program, output, func() string {
		select {
		case err := <-done:
			must(t, err)
			return output.Raw()
		case <-ctx.Done():
			t.Fatal("Bubble Tea Program did not stop before timeout")
			return ""
		}
	}, func() { close(release) }
}
func send(p *tea.Program, msgs ...tea.Msg) {
	for _, msg := range msgs {
		p.Send(msg)
	}
}
func downTo(p *tea.Program, b *fakeBackend, action string) {
	for i := 0; navigation(location{screen: databaseScreen}, b.metadata)[i].action != action; i++ {
		p.Send(tea.KeyPressMsg{Code: tea.KeyDown})
	}
}
func TestBubbleTeaProgramNavigatesCancelsClosesAndKeepsSingleConnection(t *testing.T) {
	backend := &fakeBackend{}
	model, program, out, wait, release := startProgram(t, backend, "synthetic-terminal-private")
	send(program, tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: 13}, tea.KeyPressMsg{Code: 13}, tea.PasteMsg{Content: "token"}, tea.KeyPressMsg{Code: 9}, tea.KeyPressMsg{Code: 13})
	waitRawOutput(t, out, "Secret (hidden; Enter submits, Esc/Ctrl+C cancels): ")
	release()
	waitOutput(t, out, "<hidden; entered>")
	send(program, tea.KeyPressMsg{Code: 27}, tea.KeyPressMsg{Code: 27})
	downTo(program, backend, "exit")
	program.Send(tea.KeyPressMsg{Code: 13})
	transcript := wait()
	check(t, backend.closes != 1 || backend.edits != 0 || backend.submissions != 0 || model.form != nil, "program did not cancel input and close without mutation")
	check(t, !strings.Contains(transcript, "owner database") || strings.Contains(transcript, "synthetic-terminal-private"), "terminal renderer omitted the interface or exposed input")
	backend = &fakeBackend{metadata: points("only")}
	model, program, _, wait, _ = startProgram(t, backend)
	send(program, tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyUp}, tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	rendered := wait()
	_, ok := model.TakeConnection()
	check(t, ok || backend.closes != 1 || !strings.Contains(rendered, escaped("only")), "a single connection point was activated, or exit did not close once")
}

func TestStaleSecretReadClearsValueAndCancelledRetryPreservesField(t *testing.T) {
	m := testModel(&fakeBackend{})
	open(m, "add-secret", "", "")
	m.form.focus = 1
	stale := []byte("synthetic-stale")
	staleForm := m.form
	m.back()
	m.Update(secretReadMsg{form: staleForm, index: 1, value: stale})
	for _, b := range stale {
		if b != 0 {
			t.Fatal("stale secret completion retained its value")
		}
	}
	open(m, "add-secret", "", "")
	m.form.focus = 1
	prior := []byte("synthetic-prior")
	m.form.fields[1].value = append([]byte(nil), prior...)
	m.Update(secretReadMsg{form: m.form, index: 1, err: errSecretCancelled})
	if !bytes.Equal(m.form.fields[1].value, prior) {
		t.Fatal("cancelled re-entry changed the prior in-memory value")
	}
	clear(prior)
}

func TestSecretDrainFailureRequestsQuit(t *testing.T) {
	run := func(t *testing.T, staleForm bool) {
		t.Helper()
		m := testModel(&fakeBackend{})
		open(m, "add-secret", "name", "synthetic-prior")
		m.command = &ownercommand.State{}
		completionForm := m.form
		if staleForm {
			completionForm = &form{}
		}
		value := []byte("synthetic-undrained")
		_, cmd := m.Update(secretReadMsg{form: completionForm, index: 1, value: value, err: errSecretDrainFailed})
		if cmd == nil {
			t.Fatal("drain failure did not request quit")
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Fatal("drain failure did not quit Bubble Tea")
		}
		if !zeroed(value) || m.form != nil {
			t.Fatal("drain failure retained secret bytes or the editable form")
		}
		if !errors.Is(m.CommandResult(), ownercommand.ErrOperation) {
			t.Fatal("drain failure was not reported as an operation failure")
		}
		if m.message != "Secret input could not be safely drained; exiting." || strings.Contains(m.message, "synthetic") {
			t.Fatal("drain failure message was not fixed and secret-free")
		}
	}
	t.Run("active-form", func(t *testing.T) { run(t, false) })
	t.Run("stale-form", func(t *testing.T) { run(t, true) })
}

func TestSecretExecRunAcceptsEmptyValue(t *testing.T) {
	var output, stderr bytes.Buffer
	command := &secretExec{prompt: "hidden: ", limit: 8, read: func(int) ([]byte, error) { return []byte{}, nil }}
	command.SetStdout(&output)
	command.SetStderr(&stderr)
	if err := command.Run(); err != nil {
		t.Fatal("empty secret was rejected")
	}
	if command.value == nil || len(command.value) != 0 {
		t.Fatal("empty secret was not retained as a successful value")
	}
	if output.String() != "hidden: \n" {
		t.Fatalf("captured stdout did not receive prompt marker and closing newline (length=%d)", output.Len())
	}
	if stderr.Len() != 0 {
		t.Fatalf("configured stderr received output despite captured stdout (length=%d)", stderr.Len())
	}
	if strings.Contains(output.String(), "synthetic") || strings.Contains(stderr.String(), "synthetic") {
		t.Fatal("secret output contained private data")
	}
}

func TestSecretExecRunRejectsAndWipesCancelledValue(t *testing.T) {
	value := []byte("synthetic-cancelled")
	var output bytes.Buffer
	command := &secretExec{prompt: "hidden: ", limit: 32, read: func(int) ([]byte, error) { return value, errSecretCancelled }}
	command.SetStderr(&output)
	if err := command.Run(); !errors.Is(err, errSecretCancelled) {
		t.Fatal("cancelled secret read was accepted")
	}
	if !zeroed(value) || len(command.value) != 0 {
		t.Fatal("cancelled secret value was retained")
	}
	if strings.Contains(output.String(), "synthetic-cancelled") {
		t.Fatal("secret output contained private data")
	}
}

func TestSecretFieldRejectsKeyPressAndPaste(t *testing.T) {
	m := testModel(&fakeBackend{})
	open(m, "add-secret", "name", "")
	m.form.focus = 1
	m.Update(tea.KeyPressMsg{Code: 'x', Text: "synthetic-key"})
	m.Update(tea.PasteMsg{Content: "synthetic-paste"})
	if len(m.form.fields[1].value) != 0 {
		t.Fatal("key press or paste populated the focused secret field")
	}
	if strings.Contains(m.View().Content, "synthetic-key") || strings.Contains(m.View().Content, "synthetic-paste") {
		t.Fatal("secret output contained private data")
	}
}

func TestSecretReadTransfersOnlyToBoundFieldAndRendersMasked(t *testing.T) {
	m := testModel(&fakeBackend{})
	open(m, "add-secret", "name", "")
	boundForm := m.form
	m.form.fields[1].value = []byte("synthetic-old")
	old := m.form.fields[1].value
	value := []byte("synthetic-new")
	m.Update(secretReadMsg{form: boundForm, index: 1, value: value})
	if !zeroed(old) || string(m.form.fields[1].value) != "synthetic-new" || &value[0] != &m.form.fields[1].value[0] {
		t.Fatal("successful secret result was not transferred to its bound field")
	}
	if got := m.form.display(1); got != "<hidden; entered>" {
		t.Fatal("secret field was not rendered masked")
	}
	if strings.Contains(m.View().Content, "synthetic-new") || strings.Contains(m.View().Content, "synthetic-old") {
		t.Fatal("secret output contained private data")
	}
	otherForm := &form{fields: []field{input("Value", "", 32, true, "")}}
	stale := []byte("synthetic-stale-success")
	m.Update(secretReadMsg{form: otherForm, index: 0, value: stale})
	if !zeroed(stale) || string(m.form.fields[1].value) != "synthetic-new" {
		t.Fatal("unbound successful result was retained or changed the bound field")
	}
}

func jackTestToken(tag byte) string {
	raw := make([]byte, 40)
	raw[7], raw[8] = 1, tag
	return base64.RawURLEncoding.EncodeToString(raw)
}

func pendingJackModel(t *testing.T) (*jackTestBackend, *Model, *int) {
	t.Helper()
	b := &jackTestBackend{fakeBackend: &fakeBackend{}, failFirstFlush: true}
	m, calls := jackTestModel(b, true)
	m.Update(confirmJackTestForm(t, m)())
	if m.jackController == nil || m.jackController.Status() != ownerjackflow.StatePendingSave {
		t.Fatal("failed save did not stay pending")
	}
	return b, m, calls
}

func TestJackPendingSaveIsolatesTheMenuAndEveryExitReportsTheKID(t *testing.T) {
	for _, exit := range []string{"abandon-key", "clear-input"} {
		t.Run(exit, func(t *testing.T) {
			b, m, calls := pendingJackModel(t)
			m.openForm("add-jack-binding")
			if m.form != nil || !strings.Contains(m.message, "pending") || press(m, 'x') != nil {
				t.Fatal("a second enrollment or another action started while a verified save was pending")
			}
			if exit == "abandon-key" {
				press(m, 'a')
			} else {
				m.ClearInput()
			}
			if m.TakeOrphanKID() == "" || m.jackController != nil || *calls != 1 || b.adds != 1 {
				t.Fatal("exit did not abandon the pending save and report its KID without repeating work")
			}
		})
	}
}

func TestJackRemoveUsesTheTokenCapturedWhenConfirmationOpened(t *testing.T) {
	b := &jackTestBackend{fakeBackend: &fakeBackend{}}
	m, _ := jackTestModel(b, true)
	binding := mcpdirectory.JackBindingMetadata{AccountID: "mcp-account", Token: jackTestToken(1)}
	m.metadata.RemoteMCP.JackBindings = []mcpdirectory.JackBindingMetadata{binding}
	open(m, "remove-jack-binding", "REMOVE")
	if m.form == nil || m.jackController == nil {
		t.Fatal("remove confirmation did not open")
	}
	binding.Token = jackTestToken(2) // a refresh replaced the binding before submission
	b.metadata.RemoteMCP.JackBindings = []mcpdirectory.JackBindingMetadata{binding}
	m.metadata.RemoteMCP.JackBindings = b.metadata.RemoteMCP.JackBindings
	m.form.focus = len(m.form.fields)
	_, cmd := m.Update(tea.KeyPressMsg{Code: 13})
	if cmd == nil {
		t.Fatal("confirmation was not dispatched")
	}
	m.Update(cmd())
	if b.removes != 0 || !strings.Contains(m.message, "changed") || strings.Contains(m.message, "enroll") {
		t.Fatal("remove used a token read after the confirmation opened, or its failure text offered an enrollment retry")
	}
}

func TestInitMarksFormStartAsTheTraceZero(t *testing.T) {
	m := &Model{ctx: context.Background(), backend: &fakeBackend{}, ready: true, command: &ownercommand.State{}}
	m.Init()
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	var cancel ownercommand.CancelError
	if err := m.CommandResult(); !errors.As(err, &cancel) || !strings.HasPrefix(cancel.Trace, "ready@0,tab@") {
		t.Fatalf("trace %q does not start at the form start", cancel.Trace)
	}
}

func TestKeyTraceNamesSpecialKeysAndNeverTypedText(t *testing.T) {
	TraceTextClasses(true)
	defer TraceTextClasses(false)
	for name, tc := range map[string]struct {
		key  tea.KeyPressMsg
		want string
	}{
		"tab":            {tea.KeyPressMsg{Code: tea.KeyTab}, "tab"},
		"lone modifier":  {tea.KeyPressMsg{Code: tea.KeyLeftShift, Mod: tea.ModShift}, "key-leftshift"},
		"function key":   {tea.KeyPressMsg{Code: tea.KeyF1}, "key-f1"},
		"modified fkey":  {tea.KeyPressMsg{Code: tea.KeyF1, Mod: tea.ModShift}, "key-shift+f1"},
		"space":          {tea.KeyPressMsg{Code: ' ', Text: " "}, "space"},
		"typed rune":     {tea.KeyPressMsg{Code: 'x', Text: "x"}, "rune-l"},
		"typed digit":    {tea.KeyPressMsg{Code: '2', Text: "2"}, "rune-d"},
		"typed symbol":   {tea.KeyPressMsg{Code: '$', Text: "$"}, "rune-p"},
		"mixed text":     {tea.KeyPressMsg{Code: tea.KeyExtended, Text: "a1"}, "rune-m"},
		"composed text":  {tea.KeyPressMsg{Code: tea.KeyExtended, Text: "éx"}, "rune-m"},
		"shifted letter": {tea.KeyPressMsg{Code: 'q', Mod: tea.ModShift}, "key"},
	} {
		if got := keyTrace(tc.key); got != tc.want {
			t.Fatalf("%s: keyTrace=%q want %q", name, got, tc.want)
		}
	}
}
