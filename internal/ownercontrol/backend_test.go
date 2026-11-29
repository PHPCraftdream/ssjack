package ownercontrol

import (
	"context"
	"errors"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type backendProbe struct {
	ownertui.Backend
	revision, plan uint64
	action         string
	accountID      string
	token          mcpdirectory.BindingToken
	binding        mcpdirectory.JackBinding
}

func (p *backendProbe) AtRevision(revision uint64) ownertui.Backend {
	return &backendProbe{revision: revision}
}
func (p *backendProbe) AtImportPlan(revision, plan uint64) ownertui.Backend {
	return &backendProbe{revision: revision, plan: plan}
}
func (p *backendProbe) OwnerSnapshot() (vault.DirectoryMetadata, ownerdb.Status, ownerdb.ImportStatus, error) {
	return vault.DirectoryMetadata{}, ownerdb.Status{Database: vault.SessionStatus{Revision: p.revision}}, ownerdb.ImportStatus{PlanID: p.plan}, nil
}
func (p *backendProbe) ApplyDirectory(change ownerpacket.DirectoryChange) error {
	p.action = change.Action
	return vault.ErrOwnerRevision
}
func (p *backendProbe) AddMCPJackBinding(accountID string, binding mcpdirectory.JackBinding) error {
	p.action, p.accountID, p.binding = "add", accountID, binding
	return vault.ErrOwnerRevision
}
func (p *backendProbe) ReplaceMCPJackBinding(accountID string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	p.action, p.accountID, p.token, p.binding = "replace", accountID, token, binding
	return vault.ErrOwnerRevision
}
func (p *backendProbe) RemoveMCPJackBinding(accountID string, token mcpdirectory.BindingToken) error {
	p.action, p.accountID, p.token = "remove", accountID, token
	return vault.ErrOwnerRevision
}

func TestControlWrapperForwardsMCPJackBindingsThroughRevisionScope(t *testing.T) {
	probe := &backendProbe{}
	control := &Control{backend: probe}
	binding := mcpdirectory.JackBinding{ServerID: "server", AccountName: "account", Seed: []byte("seed")}
	var token mcpdirectory.BindingToken

	scoped := control.Backend().(interface{ AtRevision(uint64) ownertui.Backend }).AtRevision(42)
	wrapped := scoped.(*backend)
	if err := wrapped.AddMCPJackBinding("account-id", binding); !errors.Is(err, vault.ErrOwnerRevision) {
		t.Fatal("add did not forward the backend error")
	}
	got := wrapped.Backend.(*backendProbe)
	if got.action != "add" || got.accountID != "account-id" || got.binding.ServerID != binding.ServerID || got.revision != 42 {
		t.Fatal("add did not forward arguments through the revision-scoped backend")
	}
	if err := wrapped.ReplaceMCPJackBinding("account-id", token, binding); !errors.Is(err, vault.ErrOwnerRevision) {
		t.Fatal("replace did not forward the backend error")
	}
	got = wrapped.Backend.(*backendProbe)
	if got.action != "replace" || got.accountID != "account-id" || got.token != token || got.binding.ServerID != binding.ServerID || got.revision != 42 {
		t.Fatal("replace did not forward arguments through the revision-scoped backend")
	}
	if err := wrapped.RemoveMCPJackBinding("account-id", token); !errors.Is(err, vault.ErrOwnerRevision) {
		t.Fatal("remove did not forward the backend error")
	}
	got = wrapped.Backend.(*backendProbe)
	if got.action != "remove" || got.accountID != "account-id" || got.token != token || got.revision != 42 {
		t.Fatal("remove did not forward arguments through the revision-scoped backend")
	}
}

func TestControlWrapperPreservesAtomicSnapshotAndTypedScopes(t *testing.T) {
	control := &Control{backend: &backendProbe{}}
	original := control.Backend().(*backend)
	scoped := original.AtImportPlan(42, 17).(*backend)
	_, status, imports, err := scoped.OwnerSnapshot()
	if err != nil || status.Database.Revision != 42 || imports.PlanID != 17 || scoped.control != control {
		t.Fatal("control wrapper lost owned operation scope")
	}
	if err := scoped.ApplyDirectory(ownerpacket.DirectoryChange{Action: "rename-server"}); !errors.Is(err, vault.ErrOwnerRevision) || scoped.Backend.(*backendProbe).action != "rename-server" {
		t.Fatal("control wrapper replaced typed directory dispatch with callback")
	}
	_, status, imports, err = original.OwnerSnapshot()
	if err != nil || status.Database.Revision != 0 || imports.PlanID != 0 {
		t.Fatal("scoped control changed retained backend")
	}
}

func TestInvalidControlLifecycleRefusesWithoutAuthority(t *testing.T) {
	if _, err := Open(nil, "", nil); !errors.Is(err, ErrControl) {
		t.Fatal("control accepted absent context")
	}
	control := &Control{closed: true}
	if err := control.Close(nil); !errors.Is(err, ErrControl) {
		t.Fatal("control accepted absent close context")
	}
	if _, _, err := control.HumanSSH(context.Background(), ownertui.Connection{}); !errors.Is(err, ErrControl) {
		t.Fatal("closed control released human SSH authority")
	}
	control.Detach()
}
