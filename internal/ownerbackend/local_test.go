package ownerbackend

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

var refusal = errors.New("synthetic owner refusal")

type recorder struct {
	*ownerdb.Manager
	action    string
	revision  uint64
	plan      uint64
	snapshots uint64
	mutation  ownerdb.ApprovalMutation
	binding   mcpdirectory.JackBinding
	token     mcpdirectory.BindingToken
	accountID string
	ctxBound  bool
}

func (r *recorder) Snapshot() (ownerdb.Snapshot, error) {
	r.snapshots++
	return ownerdb.Snapshot{
		Directory: vault.DirectoryMetadata{Servers: []vault.ServerMetadata{{ID: "server", Name: "production", Address: "synthetic.invalid:22"}}},
		Status:    ownerdb.Status{Database: vault.SessionStatus{Revision: r.snapshots}}}, nil
}

func (r *recorder) record(action string, revision uint64) error {
	r.action, r.revision = action, revision
	return refusal
}
func (r *recorder) RemoveMCPJackBinding(ctx context.Context, revision uint64, accountID string, token mcpdirectory.BindingToken) error {
	r.ctxBound = activeBound(ctx)
	r.accountID, r.token = accountID, token
	return r.record("jack-remove", revision)
}
func (r *recorder) AddMCPJackBinding(ctx context.Context, revision uint64, accountID string, binding mcpdirectory.JackBinding) error {
	r.ctxBound = activeBound(ctx)
	r.accountID, r.binding = accountID, binding
	r.binding.Seed = append([]byte(nil), binding.Seed...)
	r.binding.ServerKey = append([]byte(nil), binding.ServerKey...)
	r.binding.Generation = append([]byte(nil), binding.Generation...)
	return r.record("jack-add", revision)
}
func (r *recorder) ReplaceMCPJackBinding(ctx context.Context, revision uint64, accountID string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	r.ctxBound = activeBound(ctx)
	r.accountID, r.token, r.binding = accountID, token, binding
	r.binding.Seed = append([]byte(nil), binding.Seed...)
	r.binding.ServerKey = append([]byte(nil), binding.ServerKey...)
	r.binding.Generation = append([]byte(nil), binding.Generation...)
	return r.record("jack-replace", revision)
}
func activeBound(ctx context.Context) bool {
	_, bounded := ctx.Deadline()
	return bounded && ctx.Err() == nil
}

func (r *recorder) ApproveWithSnapshot(ctx context.Context, revision uint64, mut ownerdb.ApprovalMutation) error {
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return errors.New("synthetic missing active bound")
	}
	r.mutation = mut
	return r.record("approve", revision)
}
func (r *recorder) EditAt(revision uint64, _ func(*vault.Vault) error) error {
	return r.record("edit", revision)
}
func (r *recorder) SubmitAt(revision uint64, _ vault.OwnerChange) error {
	return r.record("submit", revision)
}
func (r *recorder) LinkAt(revision uint64, _ string, _ []byte) error {
	return r.record("link", revision)
}
func (r *recorder) ExportAt(revision uint64, _ ownerdb.ExportRequest) error {
	return r.record("export", revision)
}
func (r *recorder) InspectImportAt(revision uint64, _ string, _ []byte) error {
	return r.record("inspect", revision)
}
func (r *recorder) ConfirmImportAt(revision uint64) error { return r.record("confirm", revision) }
func (r *recorder) ResumeImportAt(revision uint64) error  { return r.record("resume-import", revision) }
func (r *recorder) AbortImportAt(revision uint64) error   { return r.record("abort-import", revision) }
func (r *recorder) RetryDatabaseAt(revision uint64) error { return r.record("retry", revision) }
func (r *recorder) ReconcileAt(revision uint64) error     { return r.record("reconcile", revision) }
func (r *recorder) ResumeDraftAt(revision uint64) error   { return r.record("resume-draft", revision) }
func (r *recorder) CancelDraftAt(revision uint64) error   { return r.record("cancel-draft", revision) }
func (r *recorder) ConfirmImportPlanAt(revision, plan uint64) error {
	r.plan = plan
	return r.record("confirm", revision)
}
func (r *recorder) ResumeImportPlanAt(revision, plan uint64) error {
	r.plan = plan
	return r.record("resume-import", revision)
}
func (r *recorder) AbortImportPlanAt(revision, plan uint64) error {
	r.plan = plan
	return r.record("abort-import", revision)
}
func (r *recorder) Edit(_ func(*vault.Vault) error) error { return r.record("unscoped-edit", 0) }

type snapshotManager struct {
	*ownerdb.Manager
	calls int
}

func (m *snapshotManager) SnapshotVault() (string, error) {
	m.calls++
	return "synthetic-snapshot", nil
}

func TestLocalJackBindingMutationsRequireRevisionAndUseManager(t *testing.T) {
	binding := mcpdirectory.JackBinding{ServerID: "server", AccountName: "account", Seed: []byte("seed-secret"), ServerKey: []byte("server-key-secret"), UserKID: "user", ServerKID: "server-kid", Audience: "gateway", Port: 4555, SSHServerID: "ssh", SSHAccount: "main", Era: "legacy", Revision: 73, Generation: []byte("caller-generation")}
	originalSeed, originalKey, originalGeneration := string(binding.Seed), string(binding.ServerKey), string(binding.Generation)
	cases := []struct {
		name string
		call func(*Local) error
		want string
	}{
		{"add", func(b *Local) error { return b.AddMCPJackBinding("account-id", binding) }, "jack-add"},
		{"replace", func(b *Local) error {
			return b.ReplaceMCPJackBinding("account-id", mcpdirectory.BindingToken{}, binding)
		}, "jack-replace"},
		{"remove", func(b *Local) error { return b.RemoveMCPJackBinding("account-id", mcpdirectory.BindingToken{}) }, "jack-remove"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			r := &recorder{}
			b := (&Local{manager: r}).AtRevision(42).(*Local)
			if err := test.call(b); !errors.Is(err, refusal) || r.action != test.want || r.revision != 42 || r.accountID != "account-id" || !r.ctxBound {
				t.Fatal("local Jack binding did not reach its bounded, revision-pinned manager method")
			}
			if test.name != "remove" {
				if string(r.binding.Seed) != originalSeed || string(r.binding.ServerKey) != originalKey || r.binding.Revision != 0 || len(r.binding.Generation) != 0 || string(binding.Seed) != originalSeed || string(binding.ServerKey) != originalKey || binding.Revision != 73 || string(binding.Generation) != originalGeneration {
					t.Fatal("local Jack binding changed source fields or passed manager-owned fields/buffers")
				}
			}
		})
	}
	for _, test := range cases {
		r := &recorder{}
		if err := test.call(&Local{manager: r}); !errors.Is(err, vault.ErrOwnerRevision) || r.action != "" {
			t.Fatal("unscoped local Jack binding reached the manager")
		}
	}
}

func TestLocalApprovalWriteMapsToManagerMutation(t *testing.T) {
	approve := ownerpacket.ApprovalChange{ApplicationName: "approvable", ApplicationPath: "/opt/approvable", ReviewedHash: strings.Repeat("ab", 32), ReplacesHash: strings.Repeat("cd", 32)}
	revoke := ownerpacket.ApprovalChange{ApplicationName: "revocable", ReviewedHash: strings.Repeat("ef", 32), ReplacesHash: strings.Repeat("12", 32)}
	for _, test := range []struct {
		name   string
		change ownerpacket.ApprovalChange
		call   func(*Local, ownerpacket.ApprovalChange) error
		want   ownerdb.ApprovalMutation
	}{
		{"approve", approve, (*Local).ApproveApplication, ownerdb.ApprovalMutation{Kind: "approve", Name: approve.ApplicationName, Path: approve.ApplicationPath, Hash: approve.ReviewedHash, Replaces: approve.ReplacesHash}},
		{"revoke", revoke, (*Local).RevokeApplication, ownerdb.ApprovalMutation{Kind: "revoke", Name: revoke.ApplicationName, Hash: revoke.ReviewedHash, Replaces: revoke.ReplacesHash}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := &recorder{}
			original := &Local{manager: r}
			if err := test.call(original.AtRevision(42).(*Local), test.change); !errors.Is(err, refusal) || r.action != "approve" || r.revision != 42 || !reflect.DeepEqual(r.mutation, test.want) {
				t.Fatal("local approval did not preserve its revision or manager mutation")
			}
			if test.name == "revoke" && r.mutation.Path != "" {
				t.Fatal("revoke mutation unexpectedly included a path")
			}
		})
	}
	invalid := ownerpacket.ApprovalChange{ApplicationPath: "synthetic-path", ReviewedHash: strings.Repeat("ab", 32)}
	for _, test := range []struct {
		change ownerpacket.ApprovalChange
		call   func(*Local, ownerpacket.ApprovalChange) error
	}{
		{invalid, (*Local).ApproveApplication},
		{ownerpacket.ApprovalChange{ApplicationName: "revocable", ApplicationPath: "/opt/revocable", ReviewedHash: strings.Repeat("ab", 32), ReplacesHash: strings.Repeat("cd", 32)}, (*Local).RevokeApplication},
	} {
		r := &recorder{}
		if err := test.call(&Local{manager: r}, test.change); !errors.Is(err, ownerpacket.ErrProtocol) || r.action != "" || r.revision != 0 {
			t.Fatal("invalid local approval reached the manager")
		}
	}
	for _, test := range []struct {
		change ownerpacket.ApprovalChange
		call   func(*Local, ownerpacket.ApprovalChange) error
	}{
		{approve, (*Local).ApproveApplication},
		{revoke, (*Local).RevokeApplication},
	} {
		r := &recorder{}
		if err := test.call(&Local{manager: r}, test.change); !errors.Is(err, vault.ErrOwnerRevision) || r.action != "" {
			t.Fatal("unscoped local approval reached the manager")
		}
	}
}

func TestLocalSnapshotVaultDelegatesToManager(t *testing.T) {
	t.Run("snapshot vault delegates to the manager", func(t *testing.T) {
		manager := &snapshotManager{}
		path, err := (&Local{manager: manager}).SnapshotVault()
		if path != "synthetic-snapshot" || err != nil || manager.calls != 1 {
			t.Fatal("local snapshot vault did not delegate exactly once")
		}
	})
}

func TestEveryScopedMutationUsesThePinnedAdmissionAPI(t *testing.T) {
	cases := map[string]func(ownertui.Backend) error{
		"edit":          func(b ownertui.Backend) error { return b.Edit(func(*vault.Vault) error { return nil }) },
		"submit":        func(b ownertui.Backend) error { return b.Submit(vault.OwnerChange{}) },
		"link":          func(b ownertui.Backend) error { return b.Link("synthetic", []byte("synthetic-master")) },
		"export":        func(b ownertui.Backend) error { return b.Export(ownerdb.ExportRequest{}) },
		"inspect":       func(b ownertui.Backend) error { return b.InspectImport("synthetic.zip", []byte("synthetic-password")) },
		"confirm":       func(b ownertui.Backend) error { return b.ConfirmImport() },
		"resume-import": func(b ownertui.Backend) error { return b.ResumeImport() },
		"abort-import":  func(b ownertui.Backend) error { return b.AbortImport() },
		"retry":         func(b ownertui.Backend) error { return b.RetryDatabase() },
		"reconcile":     func(b ownertui.Backend) error { return b.Reconcile() },
		"resume-draft":  func(b ownertui.Backend) error { return b.ResumeDraft() },
		"cancel-draft":  func(b ownertui.Backend) error { return b.CancelDraft() },
	}
	for action, call := range cases {
		t.Run(action, func(t *testing.T) {
			r := &recorder{}
			original := &Local{manager: r}
			if err := call(original.AtRevision(42)); !errors.Is(err, refusal) || r.action != action || r.revision != 42 || original.expected != nil {
				t.Fatal("scoped operation lost its revision, error or immutable original backend")
			}
		})
	}
}

func TestLocalImportDecisionsPinBothDisplayedIdentities(t *testing.T) {
	for _, call := range []func(ownertui.Backend) error{
		func(b ownertui.Backend) error { return b.ConfirmImport() },
		func(b ownertui.Backend) error { return b.ResumeImport() },
		func(b ownertui.Backend) error { return b.AbortImport() },
	} {
		r := &recorder{}
		original := &Local{manager: r}
		if err := call(original.AtImportPlan(42, 17)); !errors.Is(err, refusal) || r.revision != 42 || r.plan != 17 || original.expected != nil || original.plan != nil {
			t.Fatal("local import scope lost its displayed revision, plan, error or immutable original")
		}
	}
}

func TestUnscopedOwnerBackendRemainsIndependent(t *testing.T) {
	r := &recorder{}
	original := &Local{manager: r}
	original.AtRevision(42)
	if err := original.Edit(func(*vault.Vault) error { return nil }); !errors.Is(err, refusal) || r.action != "unscoped-edit" {
		t.Fatal("creating an operation scope changed the retained backend")
	}
}

func TestCommandAndMenuPinTheAtomicDisplayedSnapshot(t *testing.T) {
	for _, parameterized := range []bool{false, true} {
		r := &recorder{}
		model := ownertui.New(context.Background(), &Local{manager: r})
		if parameterized {
			request, err := ownercommand.Parse([]string{"rename-server", "--server", "production", "--name", "changed"}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := model.ConfigureCommand(request); err != nil {
				t.Fatal(err)
			}
		} else {
			model.Update(model.Init()())
			if err := model.Select("production", ""); err != nil {
				t.Fatal(err)
			}
			model.Update(tea.KeyPressMsg{Code: 13})
			model.Update(tea.PasteMsg{Content: "changed"})
			model.Update(tea.KeyPressMsg{Code: 9})
		}
		displayed := r.snapshots
		_, operation := model.Update(tea.KeyPressMsg{Code: 13})
		if operation == nil {
			t.Fatal("shared owner form did not reach Apply")
		}
		model.Update(operation())
		if r.action != "edit" || r.revision != displayed {
			t.Fatal("owner form combined metadata with another snapshot's revision")
		}
		model.ClearInput()
	}
}
