// Package ownerdispatch routes authenticated human-owner decisions, never MCP tools.
package ownerdispatch

import (
	"context"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownerrotation"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type rotationManager interface {
	PrepareRotation(context.Context, uint64, string, string) (ownerrotation.Plan, error)
	DecideRotation(context.Context, uint64, uint64, string, string) (ownerrotation.Plan, error)
}

type manager interface {
	Snapshot() (ownerdb.Snapshot, error)
	EditAt(uint64, func(*vault.Vault) error) error
	SubmitAt(uint64, vault.OwnerChange) error
	LinkAt(uint64, string, []byte) error
	AddMCPJackBinding(context.Context, uint64, string, mcpdirectory.JackBinding) error
	ReplaceMCPJackBinding(context.Context, uint64, string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) error
	RemoveMCPJackBinding(context.Context, uint64, string, mcpdirectory.BindingToken) error
	ExportAt(uint64, ownerdb.ExportRequest) error
	InspectImportAt(uint64, string, []byte) error
	ConfirmImportPlanAt(uint64, uint64) error
	ResumeImportPlanAt(uint64, uint64) error
	AbortImportPlanAt(uint64, uint64) error
	ReleaseImportPlan(uint64) error
	ApproveWithSnapshot(context.Context, uint64, ownerdb.ApprovalMutation) error
	RetryDatabaseAt(uint64) error
	ReconcileAt(uint64) error
	ResumeDraftAt(uint64) error
	CancelDraftAt(uint64) error
	Flush(context.Context) error
}

type Dispatcher struct {
	manager        manager
	gate           chan struct{}
	owner          *Peer
	plan           uint64
	lease          uint64
	rotationOwner  *Peer
	rotationID     string
	rotationPlan   uint64
	orphanPrepared bool
}

func New(m *ownerdb.Manager) (*Dispatcher, error) {
	if m == nil {
		return nil, ownerpacket.ErrProtocol
	}
	if _, err := m.Snapshot(); err != nil {
		return nil, err
	}
	return &Dispatcher{manager: m, gate: make(chan struct{}, 1)}, nil
}

func rotationSaveAllowed(c *ownerpacket.Command) bool {
	return c.Operation == "flush" || (c.Operation == "recovery" && c.Recovery == "retry-db")
}

func (d *Dispatcher) route(ctx context.Context, c *ownerpacket.Command) error {
	if c.Operation == "flush" {
		return d.manager.Flush(ctx)
	}
	revision := *c.Revision
	switch c.Operation {
	case "rotation":
		return ownerpacket.ErrProtocol
	case "approve_application":
		return d.manager.ApproveWithSnapshot(ctx, revision, ownerdb.ApprovalMutation{Kind: "approve", Name: c.Approval.ApplicationName, Path: c.Approval.ApplicationPath, Hash: c.Approval.ReviewedHash, Replaces: c.Approval.ReplacesHash})
	case "revoke_application":
		return d.manager.ApproveWithSnapshot(ctx, revision, ownerdb.ApprovalMutation{Kind: "revoke", Name: c.Approval.ApplicationName, Hash: c.Approval.ReviewedHash, Replaces: c.Approval.ReplacesHash})
	case "jack-binding-add", "jack-binding-replace", "jack-binding-remove":
		change := c.JackBinding
		if c.Operation == "jack-binding-remove" {
			token, err := mcpdirectory.ParseBindingToken(change.Token)
			if err != nil {
				return ownerpacket.ErrProtocol
			}
			return d.manager.RemoveMCPJackBinding(ctx, revision, change.AccountID, token)
		}
		binding := mcpdirectory.JackBinding{
			ServerID: change.ServerID, AccountName: change.AccountName, Seed: change.Seed,
			UserKID: change.UserKID, ServerKey: change.ServerKey, ServerKID: change.ServerKID,
			Audience: change.Audience, Port: change.Port, SSHServerID: change.SSHServerID,
			SSHAccount: change.SSHAccount, URL: change.URL, Era: change.Era,
		}
		if c.Operation == "jack-binding-add" {
			return d.manager.AddMCPJackBinding(ctx, revision, change.AccountID, binding)
		}
		token, err := mcpdirectory.ParseBindingToken(change.Token)
		if err != nil {
			return ownerpacket.ErrProtocol
		}
		return d.manager.ReplaceMCPJackBinding(ctx, revision, change.AccountID, token, binding)
	case "directory":
		var unencrypted bool
		err := d.manager.EditAt(revision, func(v *vault.Vault) error {
			var failed error
			unencrypted, failed = owneredit.Import(v, *c.Directory)
			return failed
		})
		return owneredit.Report(c.Directory.Report, unencrypted, err)
	case "secret":
		return d.manager.SubmitAt(revision, vault.OwnerChange(*c.Secret))
	case "link":
		return d.manager.LinkAt(revision, c.Link.Directory, c.Link.Master)
	case "export":
		return d.manager.ExportAt(revision, ownerdb.ExportRequest{
			Selection:   vault.ExportSelection{Servers: c.Export.Servers, GlobalSecrets: c.Export.Global, RemoteMCP: append([]mcpdirectory.Binding(nil), c.Export.RemoteMCP...)},
			Destination: c.Export.Destination, PlaintextConfirmation: c.Export.Confirmation,
		})
	case "inspect-import":
		return d.manager.InspectImportAt(revision, c.Inspect.Path, c.Inspect.Password)
	case "confirm-import":
		return d.manager.ConfirmImportPlanAt(revision, c.Plan)
	case "recovery":
		switch c.Recovery {
		case "resume-import":
			return d.manager.ResumeImportPlanAt(revision, c.Plan)
		case "abort-import":
			return d.manager.AbortImportPlanAt(revision, c.Plan)
		case "retry-db":
			return d.manager.RetryDatabaseAt(revision)
		case "reconcile":
			return d.manager.ReconcileAt(revision)
		case "resume-draft":
			return d.manager.ResumeDraftAt(revision)
		case "cancel-draft":
			return d.manager.CancelDraftAt(revision)
		}
	}
	return ownerpacket.ErrProtocol
}

func activeRotation(info *vault.RotationInfo) bool {
	return info != nil && vault.LiveRotationPhase(info.Phase)
}

func (d *Dispatcher) observeRotation(s ownerdb.Snapshot) {
	if !activeRotation(s.Rotation) {
		d.rotationOwner, d.rotationID, d.rotationPlan, d.orphanPrepared = nil, "", 0, false
		return
	}
	info := s.Rotation
	if d.rotationID != info.ID || d.rotationPlan != info.PlanID {
		if d.rotationOwner == nil || d.rotationOwner.closed.Load() {
			d.rotationOwner = nil
		}
		d.rotationID, d.rotationPlan = info.ID, info.PlanID
	}
	if d.rotationOwner != nil && d.rotationOwner.closed.Load() && info.Phase == vault.RotationPrepared {
		d.orphanPrepared = true
	}
}

func (d *Dispatcher) routeRotation(ctx context.Context, p *Peer, revision uint64, request *ownerpacket.Rotation, before ownerdb.Snapshot, orphan bool) error {
	api, ok := d.manager.(rotationManager)
	if !ok {
		return ownerpacket.ErrProtocol
	}
	if request.Action == "prepare" {
		if activeRotation(before.Rotation) || d.rotationOwner != nil {
			return ownerdb.ErrPending
		}
		plan, err := api.PrepareRotation(ctx, revision, request.ServerID, request.Account)
		if err == nil {
			d.rotationOwner, d.rotationID, d.rotationPlan, d.orphanPrepared = p, plan.Info.ID, plan.Info.PlanID, false
		}
		return err
	}
	if before.Rotation == nil || before.Rotation.ID != request.ID || before.Rotation.PlanID != request.PlanID {
		return vault.ErrOwnerRevision
	}
	if request.Action == "archive" {
		if before.Rotation.Phase == vault.RotationArchived {
			return vault.ErrOwnerRevision
		}
		if revision != before.Status.Database.Revision {
			return vault.ErrOwnerRevision
		}
		if before.Rotation.Phase != vault.RotationComplete || before.Status.Database.SavedRevision != revision {
			return ownerdb.ErrPending
		}
		if p.seenRotation != request.ID || p.seenRotationPlan != request.PlanID || p.seenRotationRevision != revision {
			return ownerdb.ErrPending
		}
		_, err := api.DecideRotation(ctx, revision, request.PlanID, request.ID, request.Action)
		return err
	}
	if request.Action == "retire" {
		if revision != before.Status.Database.Revision {
			return vault.ErrOwnerRevision
		}
		if before.Rotation.Phase != vault.RotationComplete || before.Status.Database.SavedRevision != revision {
			return ownerdb.ErrPending
		}
		if p.seenRotation != request.ID || p.seenRotationPlan != request.PlanID || p.seenRotationRevision != revision {
			return ownerdb.ErrPending
		}
		_, err := api.DecideRotation(ctx, revision, request.PlanID, request.ID, request.Action)
		return err
	}
	if d.rotationOwner != nil && d.rotationOwner != p {
		if !d.rotationOwner.closed.Load() || request.Action != "recover" || !orphan {
			return ownerdb.ErrPending
		}
	}
	if orphan && request.Action != "recover" && !(request.Action == "cancel" && before.Rotation.Phase == vault.RotationPrepared && p.seenRotation == request.ID && p.seenRotationPlan == request.PlanID) {
		return ownerdb.ErrPending
	}
	if request.Action == "recover" && (!orphan || p.seenRotation != request.ID || p.seenRotationPlan != request.PlanID) {
		return ownerdb.ErrPending
	}
	if orphan && request.Action == "cancel" && (before.Rotation.Phase != vault.RotationPrepared || p.seenRotation != request.ID || p.seenRotationPlan != request.PlanID) {
		return ownerdb.ErrPending
	}
	if request.Action == "install" && (orphan || d.orphanPrepared || d.rotationOwner != p || before.Rotation.Phase != vault.RotationPrepared) {
		return ownerdb.ErrPending
	}
	if (request.Action == "verify" || request.Action == "abandon") && !vault.RotationAwaitsVerification(before.Rotation.Phase) {
		return ownerdb.ErrPending
	}
	if request.Action == "commit" && before.Rotation.Phase != vault.RotationVerified && before.Rotation.Phase != vault.RotationCommitted {
		return ownerdb.ErrPending
	}
	if request.Action == "cancel" && before.Rotation.Phase != vault.RotationPrepared {
		return ownerdb.ErrPending
	}
	if d.rotationOwner == p && (d.rotationID != request.ID || d.rotationPlan != request.PlanID) {
		return ownerdb.ErrPending
	}
	if d.rotationOwner == nil && !orphan && request.Action != "recover" && !(request.Action == "cancel" && p.seenRotation == request.ID && p.seenRotationPlan == request.PlanID && before.Rotation.Phase == vault.RotationPrepared) {
		return ownerdb.ErrPending
	}
	_, err := api.DecideRotation(ctx, revision, request.PlanID, request.ID, request.Action)
	if err != nil {
		return err
	}
	if request.Action == "recover" {
		d.rotationOwner, d.rotationID, d.rotationPlan, d.orphanPrepared = p, request.ID, request.PlanID, orphan && before.Rotation.Phase == vault.RotationPrepared
	}
	if request.Action == "cancel" || request.Action == "abandon" {
		d.rotationOwner, d.rotationID, d.rotationPlan, d.orphanPrepared = nil, "", 0, false
	}
	return nil
}
