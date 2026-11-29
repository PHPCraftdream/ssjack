package ownerbackend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownerrpc"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"golang.org/x/crypto/ssh"
)

type managerBindingRemote struct {
	manager *ownerdb.Manager
}

func (r *managerBindingRemote) Close() {}
func (r *managerBindingRemote) Execute(ctx context.Context, command ownerpacket.Command) (ownerdb.Snapshot, error) {
	if command.Operation == "snapshot" {
		return r.manager.Snapshot()
	}
	if command.JackBinding == nil || command.Revision == nil {
		return ownerdb.Snapshot{}, ownerpacket.ErrProtocol
	}
	change := command.JackBinding
	token, err := mcpdirectory.ParseBindingToken(change.Token)
	if err != nil {
		return ownerdb.Snapshot{}, ownerpacket.ErrProtocol
	}
	binding := mcpdirectory.JackBinding{ServerID: change.ServerID, AccountName: change.AccountName, Seed: append([]byte(nil), change.Seed...), UserKID: change.UserKID, ServerKey: append([]byte(nil), change.ServerKey...), ServerKID: change.ServerKID, Audience: change.Audience, Port: change.Port, SSHServerID: change.SSHServerID, SSHAccount: change.SSHAccount, Era: change.Era}
	defer binding.Clear()
	if command.Operation != "jack-binding-replace" {
		return ownerdb.Snapshot{}, ownerpacket.ErrProtocol
	}
	if err := r.manager.ReplaceMCPJackBinding(ctx, *command.Revision, change.AccountID, token, binding); err != nil {
		return ownerdb.Snapshot{}, err
	}
	return ownerdb.Snapshot{}, nil
}

func TestVaultOwnerBackendRemoteBindingFullProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("production KDF test")
	}
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF runs only in GitHub CI")
	}
	path := filepath.Join(t.TempDir(), "vault")
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(serverPrivate)
	hostKey, err := ssh.NewPublicKey(serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	state := vault.New()
	if err := state.InitializeDirectory("main", vault.Target{Address: "fixture.invalid:22", User: "user", Password: []byte("synthetic target password"), HostKeys: []string{string(ssh.MarshalAuthorizedKey(hostKey))}}); err != nil {
		t.Fatal(err)
	}
	sshServerID, err := state.ServerID("main")
	if err != nil {
		t.Fatal(err)
	}
	remoteDirectory := mcpdirectory.New()
	state.RemoteMCP = remoteDirectory
	remoteServerID, err := remoteDirectory.AddServer("signed", "https://signed.invalid/mcp")
	if err != nil {
		t.Fatal(err)
	}
	accountID, err := remoteDirectory.AddAccount(mcpdirectory.Account{ServerID: remoteServerID, Name: "signed", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.CreateWithRecords(context.Background(), path, state, []byte("synthetic test password")); err != nil {
		t.Fatal(err)
	}
	manager, err := ownerdb.Open(context.Background(), path, []byte("synthetic test password"))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Discard()
	makeBinding := func(fill byte) mcpdirectory.JackBinding {
		seed := bytes.Repeat([]byte{fill}, ed25519.SeedSize)
		private := ed25519.NewKeyFromSeed(seed)
		userDigest := sha256.Sum256(private[ed25519.SeedSize:])
		clear(private)
		key := append([]byte(nil), serverPublic...)
		serverDigest := sha256.Sum256(key)
		return mcpdirectory.JackBinding{ServerID: remoteServerID, AccountName: "signed", Seed: seed, UserKID: base64.RawURLEncoding.EncodeToString(userDigest[:]), ServerKey: key, ServerKID: base64.RawURLEncoding.EncodeToString(serverDigest[:]), Audience: "gateway", Port: 12000, SSHServerID: sshServerID, SSHAccount: "main", Era: "legacy"}
	}
	initial := makeBinding(0x31)
	if err := manager.AddMCPJackBinding(context.Background(), 0, accountID, initial); err != nil {
		initial.Clear()
		t.Fatal(err)
	}
	initial.Clear()
	client := &managerBindingRemote{manager: manager}
	remote := (&Remote{ctx: context.Background(), client: client}).AtRevision(1).(*Remote)
	metadata, err := remote.Metadata()
	if err != nil || len(metadata.RemoteMCP.JackBindings) != 1 {
		t.Fatal("Remote.Metadata omitted live manager binding")
	}
	realSnapshot, err := manager.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	replyBytes, err := json.Marshal(ownerrpc.SnapshotReply(realSnapshot, nil))
	if err != nil {
		t.Fatal(err)
	}
	var wireReply ownerpacket.Reply
	if err := json.Unmarshal(replyBytes, &wireReply); err != nil {
		t.Fatal(err)
	}
	if len(wireReply.Metadata.RemoteMCP.JackBindings) != 1 || !reflect.DeepEqual(wireReply.Metadata.RemoteMCP.JackBindings[0], metadata.RemoteMCP.JackBindings[0]) {
		t.Fatal("serialized real snapshot omitted or changed redacted binding summary")
	}
	wireSummary := wireReply.Metadata.RemoteMCP.JackBindings[0]
	for _, present := range []string{wireSummary.AccountID, wireSummary.ServerID, wireSummary.SSHServerID, wireSummary.SSHAccount, wireSummary.Audience, wireSummary.Era, wireSummary.UserKID, wireSummary.ServerKID, wireSummary.Token} {
		if present == "" || !bytes.Contains(replyBytes, []byte(present)) {
			t.Fatalf("serialized real snapshot omitted summary field value %q", present)
		}
	}
	seed := makeBinding(0x31).Seed
	defer clear(seed)
	forbiddenValues := [][]byte{seed, serverPublic, []byte(`"seed"`), []byte(`"server_key"`), []byte(`"generation"`)}
	for _, secret := range [][]byte{seed, serverPublic} {
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			forbiddenValues = append(forbiddenValues, []byte(encoding.EncodeToString(secret)))
		}
		forbiddenValues = append(forbiddenValues, []byte(hex.EncodeToString(secret)))
	}
	for _, forbidden := range forbiddenValues {
		if bytes.Contains(replyBytes, forbidden) {
			t.Fatal("serialized real snapshot exposed forbidden binding material")
		}
	}
	fixture := makeBinding(0x31)
	want := mcpdirectory.JackBindingMetadata{AccountID: accountID, ServerID: remoteServerID, SSHServerID: sshServerID, SSHAccount: "main", Audience: "gateway", Port: 12000, Era: "legacy", UserKID: fixture.UserKID, ServerKID: fixture.ServerKID, Revision: 1, Token: wireSummary.Token}
	fixture.Clear()
	if wireSummary != want {
		t.Fatal("received summary differs from the fixture binding")
	}
	summary := wireSummary
	token, err := mcpdirectory.ParseBindingToken(summary.Token)
	if err != nil || token.Revision() != summary.Revision {
		t.Fatal("Remote snapshot binding token invalid")
	}
	stale := token
	replacement := makeBinding(0x32)
	if err := remote.ReplaceMCPJackBinding(accountID, token, replacement); err != nil {
		replacement.Clear()
		t.Fatal("snapshot token replacement refused")
	}
	replacement.Clear()
	next := (&Remote{ctx: context.Background(), client: client}).AtRevision(2).(*Remote)
	staleCandidate := makeBinding(0x33)
	if err := next.ReplaceMCPJackBinding(accountID, stale, staleCandidate); !errors.Is(err, vault.ErrMCPJackBindingReview) {
		staleCandidate.Clear()
		t.Fatal("real manager accepted pre-replacement token")
	}
	staleCandidate.Clear()
}

type remoteRecorder struct {
	command   ownerpacket.Command
	snapshots uint64
	revision  uint64
	plan      uint64
	closed    int
	failure   error
	approvals []vault.Approval
}

func (r *remoteRecorder) Close() { r.closed++ }
func (r *remoteRecorder) Execute(ctx context.Context, command ownerpacket.Command) (ownerdb.Snapshot, error) {
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return ownerdb.Snapshot{}, errors.New("synthetic missing active bound")
	}
	r.command = command
	if command.Directory != nil {
		owned := *command.Directory
		owned.Fields = make([][]byte, len(command.Directory.Fields))
		for i, field := range command.Directory.Fields {
			owned.Fields[i] = append([]byte(nil), field...)
		}
		r.command.Directory = &owned
	}
	if command.JackBinding != nil {
		owned := *command.JackBinding
		owned.Seed = append([]byte(nil), command.JackBinding.Seed...)
		owned.ServerKey = append([]byte(nil), command.JackBinding.ServerKey...)
		r.command.JackBinding = &owned
	}
	if command.Operation == "snapshot" {
		r.snapshots++
		revision := r.revision
		if revision == 0 {
			revision = r.snapshots
		}
		imports := ownerdb.ImportStatus{PlanID: r.plan}
		if r.plan != 0 {
			imports.Phase = ownerdb.ImportStaged
		}
		return ownerdb.Snapshot{
			Directory: vault.DirectoryMetadata{Servers: []vault.ServerMetadata{{ID: "server", Name: "production", Address: "synthetic.invalid:22"}}, Approvals: r.approvals},
			Import:    imports,
			Status:    ownerdb.Status{Database: vault.SessionStatus{Revision: revision}}}, r.failure
	}
	return ownerdb.Snapshot{}, r.failure
}

func TestRemoteJackBindingCommandsCarryRevisionAndOpaqueToken(t *testing.T) {
	binding := mcpdirectory.JackBinding{ServerID: "00000000000000000000000000000002", AccountName: "account", Seed: []byte("01234567890123456789012345678901"), ServerKey: []byte("01234567890123456789012345678901"), UserKID: strings.Repeat("u", 43), ServerKID: strings.Repeat("s", 43), Audience: "gateway", Port: 4555, SSHServerID: "00000000000000000000000000000003", SSHAccount: "main", Era: "legacy"}
	originalSeed, originalKey := string(binding.Seed), string(binding.ServerKey)
	tokenDirectory := mcpdirectory.New()
	tokenDirectory.JackBindings = map[string]mcpdirectory.JackBinding{"00000000000000000000000000000001": {Revision: 1, Generation: []byte("0123456789abcdef")}}
	parsedToken, err := tokenDirectory.JackBindingToken("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	token := parsedToken
	encoded := token.Encode()
	cases := []struct {
		name, operation, action string
		call                    func(*Remote) error
		token                   string
		includeBinding          bool
	}{
		{"add", "jack-binding-add", "add", func(b *Remote) error { return b.AddMCPJackBinding("00000000000000000000000000000001", binding) }, "", true},
		{"replace", "jack-binding-replace", "replace", func(b *Remote) error {
			return b.ReplaceMCPJackBinding("00000000000000000000000000000001", token, binding)
		}, encoded, true},
		{"remove", "jack-binding-remove", "remove", func(b *Remote) error { return b.RemoveMCPJackBinding("00000000000000000000000000000001", token) }, encoded, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			r := &remoteRecorder{failure: refusal}
			b := (&Remote{ctx: context.Background(), client: r}).AtRevision(42).(*Remote)
			if err := test.call(b); !errors.Is(err, refusal) {
				t.Fatalf("remote Jack binding error = %v", err)
			}
			want := &ownerpacket.JackBindingChange{Action: test.action, AccountID: "00000000000000000000000000000001", Token: test.token}
			if test.includeBinding {
				want.ServerID, want.AccountName = binding.ServerID, binding.AccountName
				want.Seed, want.UserKID = []byte(originalSeed), binding.UserKID
				want.ServerKey, want.ServerKID = []byte(originalKey), binding.ServerKID
				want.Audience, want.Port = binding.Audience, binding.Port
				want.SSHServerID, want.SSHAccount, want.Era = binding.SSHServerID, binding.SSHAccount, binding.Era
			}
			command := r.command
			if command.Operation != test.operation || command.Revision == nil || *command.Revision != 42 || command.JackBinding == nil || !reflect.DeepEqual(command.JackBinding, want) || command.Directory != nil || command.Secret != nil || command.Export != nil || command.Link != nil || command.Inspect != nil || command.Approval != nil || command.Recovery != "" || command.Rotation != nil {
				t.Fatal("remote Jack binding command changed operation, revision or carried fields")
			}
			if string(binding.Seed) != originalSeed || string(binding.ServerKey) != originalKey {
				t.Fatal("remote Jack binding changed caller secret buffers")
			}
		})
	}
	for _, test := range cases {
		r := &remoteRecorder{}
		if err := test.call(&Remote{ctx: context.Background(), client: r}); !errors.Is(err, vault.ErrOwnerRevision) || r.command.Operation != "" {
			t.Fatal("unscoped remote Jack binding reached the protocol")
		}
	}
}

func TestRemoteMetadataSurfacesApprovalRecords(t *testing.T) {
	want := []vault.Approval{{Name: "alpha", Path: "/opt/alpha", Hash: strings.Repeat("ab", 32)}, {Name: "beta", Path: "/opt/beta", Hash: strings.Repeat("cd", 32)}}
	r := &remoteRecorder{approvals: want}
	b := (&Remote{ctx: context.Background(), client: r}).AtRevision(1).(*Remote)
	metadata, err := b.Metadata()
	if err != nil || !reflect.DeepEqual(metadata.Approvals, want) {
		t.Fatalf("remote metadata approvals = %#v, want %#v (err %v)", metadata.Approvals, want, err)
	}
	directory, _, _, err := b.OwnerSnapshot()
	if err != nil || !reflect.DeepEqual(directory.Approvals, want) {
		t.Fatalf("remote owner snapshot approvals = %#v, want %#v (err %v)", directory.Approvals, want, err)
	}
}

func TestRemoteApprovalWriteForwardedWithRevision(t *testing.T) {
	approve := ownerpacket.ApprovalChange{ApplicationName: "approvable", ApplicationPath: "/opt/approvable", ReviewedHash: strings.Repeat("ab", 32), ReplacesHash: strings.Repeat("cd", 32)}
	revoke := ownerpacket.ApprovalChange{ApplicationName: "revocable", ReviewedHash: strings.Repeat("ef", 32), ReplacesHash: strings.Repeat("12", 32)}
	for _, test := range []struct {
		name, operation string
		change          ownerpacket.ApprovalChange
		call            func(*Remote, ownerpacket.ApprovalChange) error
	}{
		{"approve", "approve_application", approve, (*Remote).ApproveApplication},
		{"revoke", "revoke_application", revoke, (*Remote).RevokeApplication},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := &remoteRecorder{failure: refusal}
			b := (&Remote{ctx: context.Background(), client: r}).AtRevision(42).(*Remote)
			if err := test.call(b, test.change); !errors.Is(err, refusal) {
				t.Fatalf("approval error = %v", err)
			}
			command := r.command
			if command.Operation != test.operation || command.Revision == nil || *command.Revision != 42 || command.Plan != 0 || command.Approval == nil || !reflect.DeepEqual(*command.Approval, test.change) {
				t.Fatal("remote approval did not preserve its operation, revision or body")
			}
			if command.Directory != nil || command.Secret != nil || command.Export != nil || command.Link != nil || command.Inspect != nil || command.Recovery != "" || command.Rotation != nil {
				t.Fatal("remote approval set another command body")
			}
		})
	}
}

func TestRemoteRevokeRejectsPathField(t *testing.T) {
	cases := []struct {
		call func(*Remote) error
	}{
		{func(b *Remote) error {
			return b.ApproveApplication(ownerpacket.ApprovalChange{ApplicationPath: "synthetic-path", ReviewedHash: strings.Repeat("ab", 32)})
		}},
		{func(b *Remote) error {
			return b.RevokeApplication(ownerpacket.ApprovalChange{ApplicationName: "revocable", ApplicationPath: "/opt/revocable", ReviewedHash: strings.Repeat("ab", 32), ReplacesHash: strings.Repeat("cd", 32)})
		}},
	}
	for _, test := range cases {
		r := &remoteRecorder{}
		b := (&Remote{ctx: context.Background(), client: r}).AtRevision(42).(*Remote)
		if err := test.call(b); !errors.Is(err, ownerpacket.ErrProtocol) || r.command.Operation != "" {
			t.Fatal("invalid remote approval reached the protocol")
		}
	}
}

func TestRemoteApprovalErrorPropagationAndMissingRevision(t *testing.T) {
	approve := ownerpacket.ApprovalChange{ApplicationName: "approvable", ApplicationPath: "/opt/approvable", ReviewedHash: strings.Repeat("ab", 32), ReplacesHash: strings.Repeat("cd", 32)}
	revoke := ownerpacket.ApprovalChange{ApplicationName: "revocable", ReviewedHash: strings.Repeat("ef", 32), ReplacesHash: strings.Repeat("12", 32)}
	calls := []struct {
		name   string
		change ownerpacket.ApprovalChange
		call   func(*Remote, ownerpacket.ApprovalChange) error
	}{
		{"approve", approve, (*Remote).ApproveApplication},
		{"revoke", revoke, (*Remote).RevokeApplication},
	}
	for _, failure := range []error{ownerpacket.ErrReviewStale, vault.ErrOwnerRevision, refusal} {
		for _, test := range calls {
			r := &remoteRecorder{failure: failure}
			b := (&Remote{ctx: context.Background(), client: r}).AtRevision(42).(*Remote)
			if err := test.call(b, test.change); !errors.Is(err, failure) {
				t.Fatalf("%s did not preserve %v: %v", test.name, failure, err)
			}
		}
	}
	for _, test := range calls {
		r := &remoteRecorder{}
		b := &Remote{ctx: context.Background(), client: r}
		if err := test.call(b, test.change); !errors.Is(err, vault.ErrOwnerRevision) || r.command.Operation != "" {
			t.Fatalf("unscoped %s approval reached the protocol", test.name)
		}
	}
}

func TestRemoteSnapshotVaultRefusesWithoutProtocolTraffic(t *testing.T) {
	t.Run("snapshot vault refuses without protocol traffic", func(t *testing.T) {
		r := &remoteRecorder{}
		b := &Remote{ctx: context.Background(), client: r}
		path, err := b.SnapshotVault()
		if path != "" || !errors.Is(err, ownerpacket.ErrProtocol) || r.command.Operation != "" {
			t.Fatal("remote snapshot vault returned a path or reached the protocol")
		}
	})
}

func TestRemoteMutationsUseClosedCommandsAndImmutableRevision(t *testing.T) {
	absolute := func(path string) string {
		result, err := filepath.Abs(path)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	change := vault.OwnerChange{Action: "add", AliasID: "alias", Name: "token", ServerID: "server", ObjectID: "object", PreviousReference: "previous", MediaType: "text/plain", Value: []byte("synthetic private value")}
	directory := ownerpacket.DirectoryChange{Action: "rename-server", ServerID: "server", Fields: [][]byte{[]byte("changed")}}
	export := ownerdb.ExportRequest{Selection: vault.ExportSelection{Servers: map[string][]string{"server": {"main"}}, GlobalSecrets: true, RemoteMCP: []mcpdirectory.Binding{{ServerID: "01010101010101010101010101010101", AccountID: "02020202020202020202020202020202", ServerRevision: 3, AccountRevision: 4}}}, Destination: "synthetic.zip", PlaintextConfirmation: "EXPORT PLAINTEXT"}
	cases := []struct {
		call func(*Remote) error
		want ownerpacket.Command
	}{
		{func(b *Remote) error { return b.ApplyDirectory(directory) }, ownerpacket.Command{Operation: "directory", Directory: &directory}},
		{func(b *Remote) error { return b.Submit(change) }, ownerpacket.Command{Operation: "secret", Secret: &ownerpacket.SecretChange{Action: change.Action, AliasID: change.AliasID, Name: change.Name, ServerID: change.ServerID, ObjectID: change.ObjectID, PreviousReference: change.PreviousReference, MediaType: change.MediaType, Value: change.Value}}},
		{func(b *Remote) error { return b.Link("synthetic-store", []byte("synthetic-master")) }, ownerpacket.Command{Operation: "link", Link: &ownerpacket.Link{Directory: absolute("synthetic-store"), Master: []byte("synthetic-master")}}},
		{func(b *Remote) error { return b.Export(export) }, ownerpacket.Command{Operation: "export", Export: &ownerpacket.Export{Servers: export.Selection.Servers, RemoteMCP: append([]mcpdirectory.Binding(nil), export.Selection.RemoteMCP...), Global: true, Destination: absolute(export.Destination), Confirmation: export.PlaintextConfirmation}}},
		{func(b *Remote) error { return b.InspectImport("synthetic.zip", []byte("synthetic-password")) }, ownerpacket.Command{Operation: "inspect-import", Inspect: &ownerpacket.Inspect{Path: absolute("synthetic.zip"), Password: []byte("synthetic-password")}}},
		{func(b *Remote) error { return b.ConfirmImport() }, ownerpacket.Command{Operation: "confirm-import"}},
		{func(b *Remote) error { return b.ResumeImport() }, ownerpacket.Command{Operation: "recovery", Recovery: "resume-import"}},
		{func(b *Remote) error { return b.AbortImport() }, ownerpacket.Command{Operation: "recovery", Recovery: "abort-import"}},
		{func(b *Remote) error { return b.RetryDatabase() }, ownerpacket.Command{Operation: "recovery", Recovery: "retry-db"}},
		{func(b *Remote) error { return b.Reconcile() }, ownerpacket.Command{Operation: "recovery", Recovery: "reconcile"}},
		{func(b *Remote) error { return b.ResumeDraft() }, ownerpacket.Command{Operation: "recovery", Recovery: "resume-draft"}},
		{func(b *Remote) error { return b.CancelDraft() }, ownerpacket.Command{Operation: "recovery", Recovery: "cancel-draft"}},
	}
	for _, test := range cases {
		r := &remoteRecorder{failure: refusal}
		original := &Remote{ctx: context.Background(), client: r}
		if err := test.call(original); !errors.Is(err, vault.ErrOwnerRevision) || r.command.Operation != "" {
			t.Fatal("unscoped remote mutation fetched a revision or reached the wire")
		}
		b := original.AtImportPlan(42, 7).(*Remote)
		if err := test.call(b); !errors.Is(err, refusal) || original.expected != nil {
			t.Fatal("remote form lost its error or changed the retained revision scope")
		}
		revision := uint64(42)
		test.want.Revision = &revision
		if test.want.Operation == "confirm-import" || (test.want.Operation == "recovery" && (test.want.Recovery == "resume-import" || test.want.Recovery == "abort-import")) {
			test.want.Plan = 7
		}
		if !reflect.DeepEqual(r.command, test.want) {
			t.Fatal("remote form changed a closed command's scope or private input")
		}
	}
}

func TestRemoteResolvesOnlyOwnerPathsWithoutChangingCredentialBytes(t *testing.T) {
	for _, kind := range []string{"key", "password"} {
		r := &remoteRecorder{}
		b := (&Remote{ctx: context.Background(), client: r}).AtRevision(7).(*Remote)
		credential := []byte("synthetic-credential")
		change := ownerpacket.DirectoryChange{Action: "add-account", ServerID: "server", Fields: [][]byte{[]byte("main"), []byte("deploy"), []byte(kind), credential, []byte("both")}}
		if err := b.ApplyDirectory(change); err != nil {
			t.Fatal(err)
		}
		want := string(credential)
		if kind == "key" {
			var err error
			want, err = filepath.Abs(want)
			if err != nil {
				t.Fatal(err)
			}
		}
		if string(r.command.Directory.Fields[3]) != want || string(credential) != "synthetic-credential" {
			t.Fatal("remote backend changed a caller buffer or interpreted password bytes as a path")
		}
	}
	r := &remoteRecorder{}
	b := (&Remote{ctx: context.Background(), client: r}).AtRevision(7).(*Remote)
	if err := b.Link("", []byte("synthetic-master")); !errors.Is(err, ownerpacket.ErrProtocol) || r.command.Operation != "" {
		t.Fatal("empty owner path became the helper working directory")
	}
	if err := b.ApplyDirectory(ownerpacket.DirectoryChange{Action: "add-account"}); !errors.Is(err, ownerpacket.ErrProtocol) || r.command.Operation != "" {
		t.Fatal("invalid directory shape reached path interpretation or RPC")
	}
}

func TestRemoteRefusesCallbacksAndDoesNotCloseKeeperOnFailedFlush(t *testing.T) {
	r := &remoteRecorder{failure: refusal}
	b := &Remote{ctx: context.Background(), client: r}
	called := false
	if err := b.Edit(func(*vault.Vault) error { called = true; return nil }); !errors.Is(err, ownerpacket.ErrProtocol) || called || r.command.Operation != "" {
		t.Fatal("remote backend ran or serialized an arbitrary callback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Flush(ctx); !errors.Is(err, context.Canceled) || r.command.Operation != "" {
		t.Fatal("cancelled flush reached the owner channel")
	}
	if err := b.Close(context.Background()); !errors.Is(err, refusal) || r.closed != 0 || r.command.Operation != "flush" {
		t.Fatal("failed flush detached the helper or closed the keeper")
	}
	r.failure = nil
	if err := b.Close(context.Background()); err != nil || r.closed != 1 || r.command.Operation != "flush" {
		t.Fatal("saved helper close did not flush and detach")
	}
}

func TestRemoteFormKeepsItsPlanAcrossSameRevisionRefresh(t *testing.T) {
	r := &remoteRecorder{revision: 42, plan: 17}
	model := ownertui.New(context.Background(), &Remote{ctx: context.Background(), client: r})
	request, err := ownercommand.Parse([]string{"pending", "--action", "abort-import"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ConfigureCommand(request); err != nil {
		t.Fatal(err)
	}
	r.plan = 18
	model.Update(model.Init()())
	r.failure = ownerdb.ErrPending
	_, operation := model.Update(tea.KeyPressMsg{Code: 13})
	if operation == nil {
		t.Fatal("plan-scoped owner form did not reach Apply")
	}
	model.Update(operation())
	if r.command.Operation != "recovery" || r.command.Recovery != "abort-import" || r.command.Plan != 17 || r.command.Revision == nil || *r.command.Revision != 42 || r.plan != 18 {
		t.Fatal("refreshed form substituted a new plan at the same database revision")
	}
	model.ClearInput()
}

func TestRemoteCommandAndMenuUseTypedDisplayedRevision(t *testing.T) {
	for _, parameterized := range []bool{false, true} {
		r := &remoteRecorder{}
		model := ownertui.New(context.Background(), &Remote{ctx: context.Background(), client: r})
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
			t.Fatal("remote shared form did not reach Apply")
		}
		model.Update(operation())
		if r.command.Operation != "directory" || r.command.Revision == nil || *r.command.Revision != displayed || r.command.Directory == nil || r.command.Directory.Action != "rename-server" || string(r.command.Directory.Fields[0]) != "changed" {
			t.Fatal("remote form did not dispatch the typed action at its displayed revision")
		}
		model.ClearInput()
	}
}
