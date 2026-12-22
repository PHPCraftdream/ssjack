package ownerdispatch

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type recorder struct {
	*ownerdb.Manager
	snapshot  ownerdb.Snapshot
	action    string
	revision  uint64
	plan      uint64
	failure   error
	releases  int
	reads     int
	change    vault.OwnerChange
	path      string
	value     []byte
	mutation  ownerdb.ApprovalMutation
	export    ownerdb.ExportRequest
	binding   mcpdirectory.JackBinding
	accountID string
	token     mcpdirectory.BindingToken
	applying  bool // resume leaves the plan active
}

func (r *recorder) AddMCPJackBinding(_ context.Context, revision uint64, accountID string, binding mcpdirectory.JackBinding) error {
	r.binding, r.accountID = binding, accountID
	return r.record("jack-binding-add", revision, 0)
}
func (r *recorder) ReplaceMCPJackBinding(_ context.Context, revision uint64, accountID string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	r.binding, r.accountID, r.token = binding, accountID, token
	return r.record("jack-binding-replace", revision, 0)
}
func (r *recorder) RemoveMCPJackBinding(_ context.Context, revision uint64, accountID string, token mcpdirectory.BindingToken) error {
	r.accountID, r.token = accountID, token
	return r.record("jack-binding-remove", revision, 0)
}

func (r *recorder) ApproveWithSnapshot(_ context.Context, revision uint64, mut ownerdb.ApprovalMutation) error {
	r.mutation = mut
	return r.record("approve_application", revision, 0)
}
func (r *recorder) Snapshot() (ownerdb.Snapshot, error) { r.reads++; return r.snapshot, nil }
func (r *recorder) record(action string, revision, plan uint64) error {
	r.action, r.revision, r.plan = action, revision, plan
	return r.failure
}
func (r *recorder) EditAt(revision uint64, _ func(*vault.Vault) error) error {
	return r.record("directory", revision, 0)
}
func (r *recorder) SubmitAt(revision uint64, change vault.OwnerChange) error {
	r.change = change
	return r.record("secret", revision, 0)
}
func (r *recorder) LinkAt(revision uint64, path string, value []byte) error {
	r.path, r.value = path, append([]byte(nil), value...)
	return r.record("link", revision, 0)
}
func (r *recorder) ExportAt(revision uint64, request ownerdb.ExportRequest) error {
	r.export = request
	return r.record("export", revision, 0)
}
func (r *recorder) InspectImportAt(revision uint64, path string, value []byte) error {
	r.path, r.value = path, append([]byte(nil), value...)
	if r.failure == nil {
		r.snapshot.Import = ownerdb.ImportStatus{Phase: ownerdb.ImportStaged, PlanID: 17}
	}
	return r.record("inspect-import", revision, 0)
}
func (r *recorder) ConfirmImportPlanAt(revision, plan uint64) error {
	return r.record("confirm-import", revision, plan)
}
func (r *recorder) ResumeImportPlanAt(revision, plan uint64) error {
	if r.failure == nil {
		r.snapshot.Import.Phase = ownerdb.ImportComplete
		if r.applying {
			r.snapshot.Import.Phase = ownerdb.ImportApplying
		}
	}
	return r.record("resume-import", revision, plan)
}
func (r *recorder) AbortImportPlanAt(revision, plan uint64) error {
	return r.record("abort-import", revision, plan)
}
func (r *recorder) RetryDatabaseAt(revision uint64) error { return r.record("retry-db", revision, 0) }
func (r *recorder) ReconcileAt(revision uint64) error     { return r.record("reconcile", revision, 0) }
func (r *recorder) ResumeDraftAt(revision uint64) error   { return r.record("resume-draft", revision, 0) }
func (r *recorder) CancelDraftAt(revision uint64) error   { return r.record("cancel-draft", revision, 0) }
func (r *recorder) Flush(context.Context) error           { return r.record("flush", 0, 0) }
func (r *recorder) ReleaseImportPlan(plan uint64) error {
	r.releases++
	if r.snapshot.Import.PlanID != plan || r.snapshot.Import.DirectoryApplied {
		return ownerdb.ErrPending
	}
	r.snapshot.Import = ownerdb.ImportStatus{}
	return nil
}

func fixture(t *testing.T) (*Dispatcher, *recorder, *Peer, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	r := &recorder{snapshot: ownerdb.Snapshot{Status: ownerdb.Status{Database: vault.SessionStatus{Revision: 42, SavedRevision: 42}}, CipherDigest: [32]byte{1}}}
	d := &Dispatcher{manager: r, gate: make(chan struct{}, 1)}
	p, err := d.NewPeer(time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return d, r, p, ctx
}

func TestClosedDispatcherUsesEveryPinnedManagerAPI(t *testing.T) {
	revision := uint64(42)
	commands := []ownerpacket.Command{
		{Operation: "directory", Directory: &ownerpacket.DirectoryChange{Action: "rename-server", ServerID: strings.Repeat("01", 16), Fields: [][]byte{[]byte("changed")}}},
		{Operation: "secret", Secret: &ownerpacket.SecretChange{Action: "add", Name: "token", Value: []byte("synthetic private value")}},
		{Operation: "link", Link: &ownerpacket.Link{Directory: "synthetic", Master: []byte("synthetic-master")}},
		{Operation: "export", Export: &ownerpacket.Export{Servers: map[string][]string{strings.Repeat("03", 16): {"main"}}, RemoteMCP: []mcpdirectory.Binding{{ServerID: strings.Repeat("01", 16), AccountID: strings.Repeat("02", 16), ServerRevision: 3, AccountRevision: 4}}, Global: true, Destination: "synthetic.zip"}},
		{Operation: "export", Export: &ownerpacket.Export{Global: true, Destination: "legacy.zip"}},
		{Operation: "inspect-import", Inspect: &ownerpacket.Inspect{Path: "synthetic.zip"}},
		{Operation: "confirm-import", Plan: 17},
		{Operation: "flush"},
	}
	for _, action := range []string{"retry-db", "reconcile", "resume-draft", "cancel-draft", "resume-import", "abort-import"} {
		c := ownerpacket.Command{Operation: "recovery", Recovery: action}
		if action == "resume-import" || action == "abort-import" {
			c.Plan = 17
		}
		commands = append(commands, c)
	}
	for _, command := range commands {
		_, r, p, ctx := fixture(t)
		r.failure = vault.ErrOwnerRevision
		wantRevision, wantAction := revision, command.Operation
		if command.Operation == "flush" {
			wantRevision = 0
		} else {
			command.Revision = &revision
		}
		if command.Operation == "recovery" {
			wantAction = command.Recovery
		}
		reply := p.Dispatch(ctx, &command)
		if command.Secret != nil && !reflect.DeepEqual(r.change, vault.OwnerChange(*command.Secret)) {
			t.Fatal("dispatch changed private secret input")
		}
		if command.Link != nil && (r.path != command.Link.Directory || string(r.value) != string(command.Link.Master)) {
			t.Fatal("dispatch changed the selected installation or private master")
		}
		if command.Inspect != nil && (r.path != command.Inspect.Path || string(r.value) != string(command.Inspect.Password)) {
			t.Fatal("dispatch changed the archive or private password")
		}
		if command.Export != nil && (!reflect.DeepEqual(r.export.Selection.Servers, command.Export.Servers) || !reflect.DeepEqual(r.export.Selection.RemoteMCP, command.Export.RemoteMCP) || r.export.Selection.GlobalSecrets != command.Export.Global || r.export.Destination != command.Export.Destination || r.export.PlaintextConfirmation != command.Export.Confirmation) {
			t.Fatal("dispatch changed explicit export scope or confirmation")
		}
		if reply.ErrorCode != "stale" || r.action != wantAction || r.revision != wantRevision || r.plan != command.Plan || reply.Status.Revision != 42 || reply.Status.CipherDigest != ([32]byte{1}) {
			t.Fatalf("closed dispatch lost operation, revision, plan, error or receipt for %s", wantAction)
		}
	}
}

func TestJackBindingOperationsReachDedicatedManagerAPIs(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	serverKey := append([]byte(nil), private[ed25519.SeedSize:]...)
	userHash := sha256.Sum256(private[ed25519.SeedSize:])
	serverHash := sha256.Sum256(serverKey)
	userKID := base64.RawURLEncoding.EncodeToString(userHash[:])
	serverKID := base64.RawURLEncoding.EncodeToString(serverHash[:])
	accountID := strings.Repeat("01", 16)
	binding := mcpdirectory.JackBinding{ServerID: strings.Repeat("02", 16), AccountName: "signed", Seed: seed, UserKID: userKID, ServerKey: serverKey, ServerKID: serverKID, Audience: "gateway", Port: 4555, SSHServerID: strings.Repeat("03", 16), SSHAccount: "main", Era: "legacy"}
	wireBinding := &ownerpacket.JackBindingChange{Action: "add", AccountID: accountID, ServerID: binding.ServerID, AccountName: binding.AccountName, Seed: seed, UserKID: userKID, ServerKey: serverKey, ServerKID: serverKID, Audience: binding.Audience, Port: binding.Port, SSHServerID: binding.SSHServerID, SSHAccount: binding.SSHAccount, Era: binding.Era}
	// A canonical token can be generated by the directory API from an existing binding.
	directory := mcpdirectory.New()
	directory.Accounts[accountID] = mcpdirectory.Account{ServerID: binding.ServerID, Name: binding.AccountName}
	stored := binding
	stored.Revision = 1
	stored.Generation = make([]byte, 16)
	directory.JackBindings = map[string]mcpdirectory.JackBinding{accountID: stored}
	token, err := directory.JackBindingToken(accountID)
	if err != nil {
		t.Fatal(err)
	}
	commands := []struct {
		action string
		change *ownerpacket.JackBindingChange
		want   mcpdirectory.BindingToken
	}{
		{"jack-binding-add", wireBinding, mcpdirectory.BindingToken{}},
		{"jack-binding-replace", func() *ownerpacket.JackBindingChange {
			c := *wireBinding
			c.Action, c.Token = "replace", token.Encode()
			return &c
		}(), token},
		{"jack-binding-remove", &ownerpacket.JackBindingChange{Action: "remove", AccountID: accountID, Token: token.Encode()}, token},
	}
	for _, tc := range commands {
		_, r, p, ctx := fixture(t)
		command := ownerpacket.Command{Operation: tc.action, Revision: revisionPtr(42), JackBinding: tc.change}
		reply := p.Dispatch(ctx, &command)
		if reply.ErrorCode != "" || r.action != tc.action || r.revision != 42 || r.accountID != accountID || r.token != tc.want {
			t.Fatalf("%s did not map exactly to its manager method", tc.action)
		}
		if tc.action != "jack-binding-remove" && !reflect.DeepEqual(r.binding, binding) {
			t.Fatalf("%s passed non-caller fields or altered binding", tc.action)
		}
	}
}

func TestJackBindingMalformedUnknownAndMixedCommandsAreRefused(t *testing.T) {
	_, r, p, ctx := fixture(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	key := append([]byte(nil), private[ed25519.SeedSize:]...)
	userHash, serverHash := sha256.Sum256(private[ed25519.SeedSize:]), sha256.Sum256(key)
	valid := &ownerpacket.JackBindingChange{Action: "add", AccountID: strings.Repeat("01", 16), ServerID: strings.Repeat("02", 16), AccountName: "signed", Seed: seed, UserKID: base64.RawURLEncoding.EncodeToString(userHash[:]), ServerKey: key, ServerKID: base64.RawURLEncoding.EncodeToString(serverHash[:]), Audience: "gateway", Port: 4555, SSHServerID: strings.Repeat("03", 16), SSHAccount: "main", Era: "legacy"}
	badToken := *valid
	badToken.Action, badToken.Token = "replace", "bad"
	commands := []ownerpacket.Command{
		{Operation: "jack-binding-replace", Revision: revisionPtr(42), JackBinding: &badToken},
		{Operation: "jack-binding-add", Revision: revisionPtr(42), JackBinding: valid, Secret: &ownerpacket.SecretChange{Action: "add"}},
		{Operation: "jack-binding-unknown", Revision: revisionPtr(42), JackBinding: valid},
	}
	for _, command := range commands {
		if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "invalid" || r.action != "" {
			t.Fatal("malformed, unknown, or mixed jack-binding command reached manager")
		}
	}
}

func TestJackBindingStaleTokenReturnsBindingReview(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	serverKey := append([]byte(nil), private[ed25519.SeedSize:]...)
	userHash := sha256.Sum256(private[ed25519.SeedSize:])
	serverHash := sha256.Sum256(serverKey)
	clear(private)
	accountID := strings.Repeat("01", 16)
	binding := mcpdirectory.JackBinding{ServerID: strings.Repeat("02", 16), AccountName: "signed", Seed: seed, UserKID: base64.RawURLEncoding.EncodeToString(userHash[:]), ServerKey: serverKey, ServerKID: base64.RawURLEncoding.EncodeToString(serverHash[:]), Audience: "gateway", Port: 4555, SSHServerID: strings.Repeat("03", 16), SSHAccount: "main", Era: "legacy"}
	directory := mcpdirectory.New()
	directory.Accounts[accountID] = mcpdirectory.Account{ServerID: binding.ServerID, Name: binding.AccountName}
	stored := binding
	stored.Revision = 1
	stored.Generation = make([]byte, 16)
	directory.JackBindings = map[string]mcpdirectory.JackBinding{accountID: stored}
	liveToken, err := directory.JackBindingToken(accountID)
	if err != nil {
		t.Fatal(err)
	}
	staleBinding := stored
	staleBinding.Generation = append([]byte(nil), stored.Generation...)
	staleBinding.Generation[0] = 1
	directory.JackBindings[accountID] = staleBinding
	staleToken, err := directory.JackBindingToken(accountID)
	if err != nil {
		t.Fatal(err)
	}
	if staleToken == liveToken {
		t.Fatal("different binding generations produced the same token")
	}
	directory.JackBindings[accountID] = stored
	for _, tc := range []struct {
		operation string
		change    *ownerpacket.JackBindingChange
	}{
		{"jack-binding-replace", &ownerpacket.JackBindingChange{Action: "replace", AccountID: accountID, ServerID: binding.ServerID, AccountName: binding.AccountName, Seed: seed, UserKID: binding.UserKID, ServerKey: serverKey, ServerKID: binding.ServerKID, Audience: binding.Audience, Port: binding.Port, SSHServerID: binding.SSHServerID, SSHAccount: binding.SSHAccount, Era: binding.Era, Token: staleToken.Encode()}},
		{"jack-binding-remove", &ownerpacket.JackBindingChange{Action: "remove", AccountID: accountID, Token: staleToken.Encode()}},
	} {
		_, r, p, ctx := fixture(t)
		r.failure = vault.ErrMCPJackBindingReview
		command := ownerpacket.Command{Operation: tc.operation, Revision: revisionPtr(42), JackBinding: tc.change}
		reply := p.Dispatch(ctx, &command)
		if reply.ErrorCode != "binding-review" || r.action != tc.operation || r.revision != 42 || r.accountID != accountID || r.token != staleToken || r.token == liveToken {
			t.Fatalf("%s review reply/action/revision/account/token = %q/%q/%d/%q/%t", tc.operation, reply.ErrorCode, r.action, r.revision, r.accountID, r.token == staleToken)
		}
		if tc.operation == "jack-binding-replace" && !reflect.DeepEqual(r.binding, binding) {
			t.Fatal("replace review did not pass the requested binding to its manager")
		}
	}
}

func TestJackBindingStaleErrorsAndReplyDoesNotSerializeKeys(t *testing.T) {
	for _, tc := range []struct {
		failure error
		code    string
	}{{vault.ErrOwnerRevision, "stale"}} {
		_, r, p, ctx := fixture(t)
		r.failure = tc.failure
		command := ownerpacket.Command{Operation: "jack-binding-add", Revision: revisionPtr(42), JackBinding: func() *ownerpacket.JackBindingChange {
			seed := make([]byte, ed25519.SeedSize)
			for i := range seed {
				seed[i] = byte(i + 1)
			}
			private := ed25519.NewKeyFromSeed(seed)
			key := append([]byte(nil), private[ed25519.SeedSize:]...)
			u, s := sha256.Sum256(private[ed25519.SeedSize:]), sha256.Sum256(key)
			clear(private)
			return &ownerpacket.JackBindingChange{Action: "add", AccountID: strings.Repeat("01", 16), ServerID: strings.Repeat("02", 16), AccountName: "signed", Seed: seed, UserKID: base64.RawURLEncoding.EncodeToString(u[:]), ServerKey: key, ServerKID: base64.RawURLEncoding.EncodeToString(s[:]), Audience: "gateway", Port: 4555, SSHServerID: strings.Repeat("03", 16), SSHAccount: "main", Era: "legacy"}
		}()}
		reply := p.Dispatch(ctx, &command)
		if reply.ErrorCode != tc.code {
			t.Fatalf("error %v mapped to %q, want %q", tc.failure, reply.ErrorCode, tc.code)
		}
		encoded, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(command.JackBinding.Seed)) || strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(command.JackBinding.ServerKey)) {
			t.Fatal("dispatch reply serialized binding secret material")
		}
	}
}

func TestLiveHelperOwnsItsPlanAndDisconnectDropsOnlyNoEffectRAM(t *testing.T) {
	d, r, a, ctx := fixture(t)
	b, err := d.NewPeer(time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	revision := uint64(42)
	if reply := a.Dispatch(ctx, &ownerpacket.Command{Operation: "inspect-import", Revision: &revision, Inspect: &ownerpacket.Inspect{Path: "synthetic.zip"}}); reply.ErrorCode != "" {
		t.Fatal("owner inspection failed")
	}
	b.Dispatch(ctx, &ownerpacket.Command{Operation: "snapshot"})
	before := r.snapshot
	r.action = ""
	if reply := b.Dispatch(ctx, &ownerpacket.Command{Operation: "recovery", Revision: &revision, Plan: 17, Recovery: "abort-import"}); reply.ErrorCode != "pending" || r.action != "" || !reflect.DeepEqual(r.snapshot, before) {
		t.Fatal("another helper used metadata as authority over an active plan")
	}
	if err := a.EndLease(ctx); err != nil || r.releases != 1 || r.snapshot.Import.PlanID != 0 {
		t.Fatal("departing helper leaked its no-effect RAM plan")
	}
	if err := a.EndLease(ctx); err != nil || r.releases != 1 {
		t.Fatal("lease cleanup replayed plan release")
	}
	if reply := a.Dispatch(ctx, &ownerpacket.Command{Operation: "snapshot"}); reply.ErrorCode != "authentication" {
		t.Fatal("closed helper retained dispatcher access")
	}
}

func TestPartialPlanNeedsFreshSnapshotAndExplicitRecoveryAfterDisconnect(t *testing.T) {
	d, r, a, ctx := fixture(t)
	revision := uint64(42)
	a.Dispatch(ctx, &ownerpacket.Command{Operation: "inspect-import", Revision: &revision, Inspect: &ownerpacket.Inspect{Path: "synthetic.zip"}})
	r.snapshot.Import.Phase, r.snapshot.Import.DirectoryApplied = ownerdb.ImportPartial, true
	before := r.snapshot
	if err := a.EndLease(ctx); !errors.Is(err, ownerdb.ErrPending) || !reflect.DeepEqual(r.snapshot, before) {
		t.Fatal("disconnect silently discarded a partial-effect plan")
	}
	b, err := d.NewPeer(time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	r.action = ""
	resume := ownerpacket.Command{Operation: "recovery", Revision: &revision, Plan: 17, Recovery: "resume-import"}
	if reply := b.Dispatch(ctx, &resume); reply.ErrorCode != "pending" || r.action != "" {
		t.Fatal("new helper auto-adopted a partial plan without seeing it")
	}
	b.Dispatch(ctx, &ownerpacket.Command{Operation: "snapshot"})
	if reply := b.Dispatch(ctx, &resume); reply.ErrorCode != "" || r.action != "resume-import" || r.plan != 17 {
		t.Fatal("fresh explicit recovery did not target the retained exact plan")
	}
}

func TestPartialPlanSnapshotCountsOnlyAfterTheLatestRelease(t *testing.T) {
	d, r, a, ctx := fixture(t)
	peer := func() *Peer {
		p, err := d.NewPeer(time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	b, c := peer(), peer()
	r.applying = true
	revision := uint64(42)
	snapshot := &ownerpacket.Command{Operation: "snapshot"}
	resume := &ownerpacket.Command{Operation: "recovery", Revision: &revision, Plan: 17, Recovery: "resume-import"}
	partial := func() {
		r.snapshot.Import = ownerdb.ImportStatus{Phase: ownerdb.ImportPartial, PlanID: 17, DirectoryApplied: true}
		r.action = ""
	}
	refused := func(p *Peer, when string) {
		t.Helper()
		if reply := p.Dispatch(ctx, resume); reply.ErrorCode != "pending" || r.action != "" {
			t.Fatalf("recovery accepted a snapshot taken %s", when)
		}
	}
	a.Dispatch(ctx, &ownerpacket.Command{Operation: "inspect-import", Revision: &revision, Inspect: &ownerpacket.Inspect{Path: "synthetic.zip"}})
	partial()
	b.Dispatch(ctx, snapshot)
	if err := a.EndLease(ctx); !errors.Is(err, ownerdb.ErrPending) {
		t.Fatal("disconnect discarded a partial plan")
	}
	refused(b, "while the previous owner was live")
	b.Dispatch(ctx, snapshot)
	c.Dispatch(ctx, snapshot)
	if reply := c.Dispatch(ctx, resume); reply.ErrorCode != "" || r.action != "resume-import" {
		t.Fatal("fresh recovery was refused")
	}
	partial()
	if err := c.EndLease(ctx); !errors.Is(err, ownerdb.ErrPending) {
		t.Fatal("disconnect discarded a partial plan")
	}
	refused(b, "before another owner held the same plan")
	b.Dispatch(ctx, snapshot)
	r.snapshot.Status.Database.Revision, revision = 43, 43
	refused(b, "at an older revision")
	b.Dispatch(ctx, snapshot)
	if reply := b.Dispatch(ctx, resume); reply.ErrorCode != "" || r.action != "resume-import" || r.plan != 17 {
		t.Fatal("fresh recovery after the latest release was refused")
	}
}

func revisionPtr(value uint64) *uint64 { return &value }

func TestInvalidExpiredOrUnboundedPeerCannotReachManager(t *testing.T) {
	_, r, p, ctx := fixture(t)
	if reply := p.Dispatch(ctx, &ownerpacket.Command{Operation: "get-secret"}); reply.ErrorCode != "invalid" || r.reads != 0 {
		t.Fatal("open-ended secret getter reached the manager")
	}
	if reply := p.Dispatch(context.Background(), &ownerpacket.Command{Operation: "snapshot"}); reply.ErrorCode != "invalid" || r.reads != 0 {
		t.Fatal("unbounded dispatcher reached the manager")
	}
	p.deadline = time.Now().Add(-time.Second)
	if reply := p.Dispatch(ctx, &ownerpacket.Command{Operation: "snapshot"}); reply.ErrorCode != "authentication" || r.reads != 0 {
		t.Fatal("expired lease reached the manager")
	}
}

func TestUnknownApprovalOperationRejected(t *testing.T) {
	_, r, p, ctx := fixture(t)
	command := ownerpacket.Command{Operation: "approve_everything", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
	if command.Valid() {
		t.Fatal("unknown approval-like operation was wire-valid")
	}
	if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "invalid" || r.reads != 0 || r.action != "" || r.mutation != (ownerdb.ApprovalMutation{}) {
		t.Fatal("unknown approval-like operation reached the manager")
	}
}

func TestApprovalOperationRequiresRevision(t *testing.T) {
	_, r, p, ctx := fixture(t)
	command := ownerpacket.Command{Operation: "approve_application", Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
	if command.Valid() {
		t.Fatal("approval without a revision was valid")
	}
	if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "invalid" || r.reads != 0 {
		t.Fatal("approval without a revision reached the manager")
	}
}

func TestApprovalOperationRequiresOwnerChannel(t *testing.T) {
	t.Run("closed-peer", func(t *testing.T) {
		_, r, p, ctx := fixture(t)
		p.closed.Store(true)
		command := ownerpacket.Command{Operation: "approve_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
		if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "authentication" || r.reads != 0 {
			t.Fatal("closed peer reached the manager")
		}
	})
	t.Run("expired-lease", func(t *testing.T) {
		_, r, p, ctx := fixture(t)
		p.deadline = time.Now().Add(-time.Second)
		command := ownerpacket.Command{Operation: "approve_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
		if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "authentication" || r.reads != 0 {
			t.Fatal("expired lease reached the manager")
		}
	})
}

func TestApproveApplicationReachesManagerWithExactMutation(t *testing.T) {
	_, r, p, ctx := fixture(t)
	reviewed, live := strings.Repeat("0a", 32), strings.Repeat("0b", 32) // distinct, so swapped fields are detected
	command := ownerpacket.Command{Operation: "approve_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: reviewed, ReplacesHash: live}}
	reply := p.Dispatch(ctx, &command)
	want := ownerdb.ApprovalMutation{Kind: "approve", Name: "editor", Path: "/opt/editor", Hash: reviewed, Replaces: live}
	if r.mutation != want || r.action != "approve_application" || r.revision != 42 || reply.ErrorCode != "" {
		t.Fatal("approval mutation did not reach manager exactly")
	}
}

func TestRevokeApplicationReachesManagerWithExactMutation(t *testing.T) {
	_, r, p, ctx := fixture(t)
	reviewed, live := strings.Repeat("0a", 32), strings.Repeat("0b", 32)
	command := ownerpacket.Command{Operation: "revoke_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ReviewedHash: reviewed, ReplacesHash: live}}
	reply := p.Dispatch(ctx, &command)
	want := ownerdb.ApprovalMutation{Kind: "revoke", Name: "editor", Hash: reviewed, Replaces: live}
	if r.mutation != want || r.action != "approve_application" || r.revision != 42 || reply.ErrorCode != "" {
		t.Fatal("revoke mutation did not reach manager exactly (the wire carries no path)")
	}
}

func TestApprovalReviewStaleCrossesWireAsReview(t *testing.T) {
	_, r, p, ctx := fixture(t)
	r.failure = ownerdb.ErrApprovalReview
	command := ownerpacket.Command{Operation: "approve_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
	if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "review" {
		t.Fatal("approval review error was not preserved")
	}
}

func TestApprovalStaleRevisionMapsToStale(t *testing.T) {
	_, r, p, ctx := fixture(t)
	r.failure = vault.ErrOwnerRevision
	command := ownerpacket.Command{Operation: "approve_application", Revision: revisionPtr(42), Approval: &ownerpacket.ApprovalChange{ApplicationName: "editor", ApplicationPath: "/opt/editor", ReviewedHash: strings.Repeat("0a", 32)}}
	if reply := p.Dispatch(ctx, &command); reply.ErrorCode != "stale" {
		t.Fatal("stale owner revision was not preserved")
	}
}
