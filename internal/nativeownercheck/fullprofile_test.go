package nativeownercheck

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/application/discovery"
	"github.com/PHPCraftdream/ssjack/internal/appstoreanchorreply"
	"github.com/PHPCraftdream/ssjack/internal/appstoreanchorrequest"
	"github.com/PHPCraftdream/ssjack/internal/appstorecrypto"
	"github.com/PHPCraftdream/ssjack/internal/appstoreentry"
	"github.com/PHPCraftdream/ssjack/internal/appstorefile"
	"github.com/PHPCraftdream/ssjack/internal/appstoreheader"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerbackend"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerfs"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerlocal"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownerrpc"
	"github.com/PHPCraftdream/ssjack/internal/ownerservice"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"golang.org/x/crypto/ssh"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func header(t *testing.T) appstoreheader.Header {
	t.Helper()
	var raw [appstoreheader.Size]byte
	copy(raw[:8], "SSAPP001")
	binary.BigEndian.PutUint16(raw[8:10], 1)
	_, err := rand.Read(raw[12:44])
	must(t, err)
	binary.BigEndian.PutUint32(raw[60:64], appstoreheader.ChunkSize)
	binary.BigEndian.PutUint64(raw[64:72], appstoreheader.ChunkSize)
	binary.BigEndian.PutUint32(raw[72:76], 1)
	_, err = rand.Read(raw[80:])
	must(t, err)
	parsed, err := appstoreheader.Parse(raw[:])
	must(t, err)
	return parsed
}

func TestNativeOwnerJackEnrollmentProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance runs in native GitHub CI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	rig := newSharedNativeJackRig(t, ctx)
	defer rig.cleanup(t, ctx)

	t.Run("wrong-host-key-pin", func(t *testing.T) {
		rig.setSSHHostPin(t, false)
		before := rig.snapshot(t)
		result, err := rig.enroll(t, "wrong-pin")
		if !errors.Is(err, ownerjack.ErrDefinite) || result.KID != "" {
			t.Fatal("wrong host key pin was not rejected definitely")
		}
		stats := rig.gateway.stats()
		if stats.sshAccepted < 1 {
			t.Fatal("wrong host key pin was refused before the SSH host key was ever presented")
		}
		if stats.enrollRequests != 0 || stats.gatewayRequests != 0 || len(stats.forwarded) != 0 || stats.passwordAuth != 0 {
			t.Fatal("wrong host key pin reached enrollment or opened a forwarded channel")
		}
		files, globErr := filepath.Glob(rig.path + ".jack-binding-snapshot-*.ssjack.ktav")
		if globErr != nil || len(files) != 0 {
			t.Fatal("wrong host key pin created a Jack recovery snapshot")
		}
		after := rig.snapshot(t)
		if before.Status.Database.Revision != after.Status.Database.Revision || before.Status.Database.SavedRevision != after.Status.Database.SavedRevision || before.CipherDigest != after.CipherDigest || !reflect.DeepEqual(before.Directory, after.Directory) {
			t.Fatal("wrong host key pin changed the owner RPC snapshot")
		}
		rig.setSSHHostPin(t, true)
	})

	t.Run("mismatched-admin", func(t *testing.T) {
		result, err := rig.enroll(t, "mismatched-admin")
		if err != nil || result.KID != rig.userKID || result.Name != "native-owner-profile" || result.Admin {
			t.Fatal("mismatched admin did not return the verified non-admin result")
		}
		assertNativeJackDispatch(t, rig.gateway.stats(), rig.gateway, rig.userKID, 0)
	})

	t.Run("mismatched-kid", func(t *testing.T) {
		result, err := rig.enroll(t, "mismatched-kid")
		if !errors.Is(err, ownerjack.ErrUncertain) || result.KID != "" {
			t.Fatal("mismatched KID did not return an unaccepted uncertain result")
		}
		assertNativeJackDispatch(t, rig.gateway.stats(), rig.gateway, rig.userKID, 0)
	})

	t.Run("persist-reopen", func(t *testing.T) {
		result, err := rig.enroll(t, "persist")
		if err != nil || result.KID != rig.userKID || result.Name != "native-owner-profile" || !result.Admin {
			t.Fatal("successful enrollment result did not match the verified identity")
		}
		verifyNativeSignedEndpoints(t, ctx, rig.accessor, rig.revision, rig.sshServerID, "enroll", rig.gateway, rig.seed, rig.invite, rig.gateway.serverPub, rig.gateway.port(), &rig.errorStrings)
		assertNativeJackDispatch(t, rig.gateway.stats(), rig.gateway, rig.userKID, 1)
		rig.testAndPersistBinding(t, ctx)
	})

	t.Run("secret-redaction", func(t *testing.T) {
		if rig.reopened == nil || len(rig.savedRPCMetadata) == 0 {
			t.Fatal("persisted metadata was not available for redaction review")
		}
		containsAuditSecret := func(text []byte) bool {
			return containsNativeJackSecret(text, rig.auditSeed, rig.auditInvite, rig.gateway.serverPub) || containsNativeJackSecret(text, rig.auditSeed, rig.auditInviteRaw, rig.gateway.serverPub)
		}
		if containsAuditSecret(rig.savedRPCMetadata) {
			t.Fatal("owner RPC metadata exposed private enrollment material")
		}
		metadata := rig.reopened.RemoteMCP.Metadata()
		if containsAuditSecret(mustJSON(metadata)) {
			t.Fatal("reopened redacted metadata exposed private enrollment material")
		}
		assertNativeJackBindingMetadata(t, metadata, rig.accountID, rig.remoteServerID, rig.sshServerID, "enroll", "native-owner-jack-audience", rig.gateway.port(), rig.userKID, jack.KeyID(rig.gateway.serverPub))
		for _, text := range rig.errorStrings {
			if containsAuditSecret([]byte(text)) {
				t.Fatal("captured error exposed private enrollment material")
			}
		}
	})
}

type sharedNativeJackRig struct {
	path             string
	password         []byte
	ctx              context.Context
	gateway          *nativeJackGateway
	manager          *ownerdb.Manager
	service          *ownerservice.Service
	accessor         *nativeJackAccessor
	remote           *ownerbackend.Remote
	sshServerID      string
	remoteServerID   string
	accountID        string
	revision         uint64
	seed             []byte
	invite           []byte
	auditSeed        []byte
	auditInvite      []byte
	auditInviteRaw   []byte
	userKID          string
	reopened         *vault.Vault
	savedRPCMetadata []byte
	errorStrings     []string
	helperClosed     bool
	serviceClosed    bool
	managerClosed    bool
}

func newSharedNativeJackRig(t *testing.T, ctx context.Context) *sharedNativeJackRig {
	t.Helper()
	rig := &sharedNativeJackRig{path: filepath.Join(t.TempDir(), "native-jack-vault.ktav"), password: []byte("synthetic native jack production KDF password"), ctx: ctx}
	rig.gateway = newNativeJackGateway(t)
	state := vault.NewDirectory()
	var err error
	rig.sshServerID, err = state.AddServer("enrollment-ssh", "enroll", vault.Target{
		Address: rig.gateway.address(), User: "native-owner", Password: []byte("native-acceptance-password"),
		HostKeys: []string{string(ssh.MarshalAuthorizedKey(rig.gateway.hostKey))}, Usage: "agent",
	})
	if err != nil {
		t.Fatal("could not create the synthetic SSH owner account")
	}
	state.RemoteMCP = mcpdirectory.New()
	rig.remoteServerID, err = state.RemoteMCP.AddServer("signed-gateway", "https://mcp.invalid/mcp")
	if err != nil {
		t.Fatal("could not create the enabled remote MCP server")
	}
	rig.accountID, err = state.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: rig.remoteServerID, Name: "owner-enrollment", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal("could not create the enabled remote MCP account")
	}
	if err := vault.CreateWithRecords(ctx, rig.path, state, rig.password); err != nil {
		state.Close()
		t.Fatal("could not create the production-KDF vault fixture")
	}
	state.Close()
	rig.manager, err = ownerdb.Open(ctx, rig.path, rig.password)
	if err != nil {
		t.Fatal("could not open the owner manager")
	}
	rig.service, err = ownerservice.Start(ctx, rig.manager, ownerservice.DefaultVerifier())
	if err != nil {
		t.Fatal("could not start the owner service")
	}
	endpoint, err := ownerlocal.Identity(rig.path)
	if err != nil {
		t.Fatal("could not locate the native owner RPC endpoint")
	}
	rig.accessor, rig.remote = attachNativeJackHelper(t, ctx, rig.path, rig.password, endpoint.Binding)
	snapshot, err := rig.accessor.client.Execute(ctx, ownerpacket.Command{Operation: "snapshot"})
	rig.checkError(t, err)
	if err != nil || snapshot.Status.Database.SavedRevision != snapshot.Status.Database.Revision || snapshot.Status.Database.Pending || snapshot.Status.Database.Err != nil {
		t.Fatal("initial owner RPC revision was not durably saved")
	}
	rig.revision = snapshot.Status.Database.Revision
	return rig
}

func (r *sharedNativeJackRig) cleanup(t *testing.T, ctx context.Context) {
	t.Helper()
	if !r.helperClosed {
		closeNativeJackHelper(t, ctx, r.accessor, r.remote)
	}
	if r.service != nil && !r.serviceClosed {
		shutdown, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := r.service.Close(shutdown); err != nil {
			t.Error("owner service did not stop safely")
		}
	}
	if r.manager != nil && !r.managerClosed {
		shutdown, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := r.manager.Close(shutdown); err != nil {
			t.Error("owner manager did not close safely")
		}
	}
	clear(r.password)
	clear(r.seed)
	clear(r.invite)
	clear(r.auditSeed)
	clear(r.auditInvite)
	clear(r.auditInviteRaw)
	if r.reopened != nil {
		r.reopened.Close()
	}
}

func (r *sharedNativeJackRig) checkError(t *testing.T, err error) {
	t.Helper()
	checkNativeJackError(t, err, r.seed, r.invite, r.gateway.serverPub)
	checkNativeJackError(t, err, r.auditSeed, r.auditInvite, r.gateway.serverPub)
	checkNativeJackError(t, err, r.auditSeed, r.auditInviteRaw, r.gateway.serverPub)
	if err != nil {
		r.errorStrings = append(r.errorStrings, err.Error())
	}
}

func (r *sharedNativeJackRig) snapshot(t *testing.T) ownerdb.Snapshot {
	t.Helper()
	snapshot, err := r.accessor.client.Execute(r.ctx, ownerpacket.Command{Operation: "snapshot"})
	r.checkError(t, err)
	if err != nil {
		t.Fatal("owner RPC snapshot failed")
	}
	if snapshot.Status.Err != nil {
		r.checkError(t, snapshot.Status.Err)
		t.Fatal("owner RPC snapshot reported an operation failure")
	}
	if snapshot.Status.Database.Err != nil {
		r.checkError(t, snapshot.Status.Database.Err)
		t.Fatal("owner RPC snapshot reported a database failure")
	}
	if containsNativeJackSecret(mustJSON(snapshot.Directory.RemoteMCP), r.seed, r.invite, r.gateway.serverPub) {
		t.Fatal("owner RPC metadata exposed private enrollment material")
	}
	return snapshot
}

func (r *sharedNativeJackRig) setSSHHostPin(t *testing.T, trusted bool) {
	t.Helper()
	current := r.snapshot(t)
	pin := r.gateway.hostKey
	if !trusted {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal("could not create the wrong SSH pin fixture")
		}
		pin, err = ssh.NewPublicKey(private.Public())
		clear(private)
		if err != nil {
			t.Fatal("could not encode the wrong SSH pin fixture")
		}
	}
	encodedPin := string(ssh.MarshalAuthorizedKey(pin))
	if err := r.manager.EditAt(current.Status.Database.Revision, func(v *vault.Vault) error {
		target := v.Targets[v.Servers[r.sshServerID].Accounts["enroll"]]
		target.HostKeys = []string{encodedPin}
		return v.SetAccount(r.sshServerID, "enroll", target)
	}); err != nil {
		r.checkError(t, err)
		t.Fatal("could not update the synthetic host-key pin")
	}
	if err := r.manager.Flush(r.ctx); err != nil {
		r.checkError(t, err)
		t.Fatal("could not flush the synthetic host-key pin")
	}
	current = r.snapshot(t)
	r.revision = current.Status.Database.Revision
}

func (r *sharedNativeJackRig) enroll(t *testing.T, mode string) (ownerjack.Result, error) {
	t.Helper()
	clear(r.seed)
	clear(r.invite)
	seed, kid, err := ownerjack.NewSeed()
	if err != nil {
		t.Fatal("could not create a fresh enrollment seed")
	}
	r.seed, r.userKID = seed, kid
	t.Cleanup(func() { clear(seed) })
	rawInvite := make([]byte, 32)
	if _, err := rand.Read(rawInvite); err != nil {
		t.Fatal("could not create a single-use enrollment invite")
	}
	if mode == "persist" {
		clear(r.auditSeed)
		clear(r.auditInvite)
		clear(r.auditInviteRaw)
		r.auditSeed = append([]byte(nil), seed...)
		r.auditInviteRaw = append([]byte(nil), rawInvite...)
	}
	r.invite = []byte(base64.RawURLEncoding.EncodeToString(rawInvite))
	if mode == "persist" {
		r.auditInvite = append([]byte(nil), r.invite...)
	}
	clear(rawInvite)
	activeInvite := r.invite
	t.Cleanup(func() { clear(activeInvite) })
	r.gateway.begin(mode, string(r.invite))
	provider := ownerjack.AttachedProvider{Accessor: r.accessor, Revision: r.revision}
	result, enrollErr := ownerjack.Enroll(r.ctx, provider, ownerjack.EnrollmentConfig{
		GatewayPort: r.gateway.port(), Audience: "native-owner-jack-audience", Name: "native-owner-profile",
		Invite: append([]byte(nil), r.invite...), Seed: append([]byte(nil), r.seed...), ServerKey: append([]byte(nil), r.gateway.serverPub...),
		SSHServerID: r.sshServerID, SSHAccount: "enroll", Timeout: 10 * time.Second,
	})
	r.checkError(t, enrollErr)
	return result, enrollErr
}

func (r *sharedNativeJackRig) testAndPersistBinding(t *testing.T, ctx context.Context) {
	t.Helper()
	before := r.snapshot(t)
	firstCipher, err := os.ReadFile(r.path)
	if err != nil {
		r.checkError(t, err)
		t.Fatal("could not read the initial encrypted vault")
	}
	preSaveDigest := sha256.Sum256(firstCipher)
	clear(firstCipher)
	if preSaveDigest != before.CipherDigest {
		t.Fatal("initial encrypted vault digest did not match the owner RPC snapshot")
	}
	binding := mcpdirectory.JackBinding{
		ServerID: r.remoteServerID, AccountName: "owner-enrollment", Seed: append([]byte(nil), r.seed...),
		UserKID: r.userKID, ServerKey: append([]byte(nil), r.gateway.serverPub...), ServerKID: jack.KeyID(r.gateway.serverPub),
		Audience: "native-owner-jack-audience", Port: r.gateway.port(), SSHServerID: r.sshServerID,
		SSHAccount: "enroll", Era: "legacy", Revision: 1, Generation: bytes.Repeat([]byte{0x54}, 16),
	}
	backend := r.remote.AtRevision(before.Status.Database.Revision).(interface {
		AddMCPJackBinding(string, mcpdirectory.JackBinding) error
	})
	if err := backend.AddMCPJackBinding(r.accountID, binding); err != nil {
		r.checkError(t, err)
		t.Fatal("could not save the verified Jack binding")
	}
	clear(binding.Seed)
	clear(binding.ServerKey)
	pollErr := pollNativeJackDurability(ctx, r.accessor.client, before.Status.Database.Revision, r.seed, r.invite, r.gateway.serverPub)
	if pollErr != nil {
		r.checkError(t, pollErr)
		t.Fatal("owner RPC binding snapshot did not become durable")
	}
	saved := r.snapshot(t)
	r.savedRPCMetadata = mustJSON(saved.Directory.RemoteMCP)
	if len(saved.Directory.RemoteMCP.JackBindings) != 1 || saved.Status.Database.SavedRevision != saved.Status.Database.Revision || saved.Status.Database.Revision != before.Status.Database.Revision+1 {
		t.Fatal("saved RPC snapshot did not contain the exact new binding revision")
	}
	files, err := filepath.Glob(r.path + ".jack-binding-snapshot-*.ssjack.ktav")
	if err != nil || len(files) != 1 {
		t.Fatal("first Jack binding did not create exactly one recovery ciphertext")
	}
	backup, err := os.ReadFile(files[0])
	if err != nil {
		r.checkError(t, err)
		t.Fatal("could not read Jack recovery ciphertext")
	}
	if sha256.Sum256(backup) != preSaveDigest || containsNativeJackSecret(backup, r.seed, r.invite, r.gateway.serverPub) {
		clear(backup)
		t.Fatal("Jack recovery ciphertext did not match the first-save digest")
	}
	clear(backup)
	duplicate := mcpdirectory.JackBinding{
		ServerID: r.remoteServerID, AccountName: "owner-enrollment", Seed: append([]byte(nil), r.seed...), UserKID: r.userKID,
		ServerKey: append([]byte(nil), r.gateway.serverPub...), ServerKID: jack.KeyID(r.gateway.serverPub),
		Audience: "native-owner-jack-audience", Port: r.gateway.port(), SSHServerID: r.sshServerID,
		SSHAccount: "enroll", Era: "legacy", Revision: 1, Generation: bytes.Repeat([]byte{0x54}, 16),
	}
	if err := r.remote.AtRevision(saved.Status.Database.Revision).(interface {
		AddMCPJackBinding(string, mcpdirectory.JackBinding) error
	}).AddMCPJackBinding(r.accountID, duplicate); err == nil {
		t.Fatal("second add for the same account was accepted")
	} else {
		r.checkError(t, err)
	}
	clear(duplicate.Seed)
	clear(duplicate.ServerKey)
	after := r.snapshot(t)
	if after.Status.Database.Revision != saved.Status.Database.Revision || len(after.Directory.RemoteMCP.JackBindings) != 1 {
		t.Fatal("duplicate add changed persisted binding count or revision")
	}
	if err := r.remote.Close(ctx); err != nil {
		r.checkError(t, err)
		t.Fatal("attached owner backend did not flush before reopen")
	}
	r.accessor.unlock.Close()
	r.helperClosed = true
	if err := r.service.Close(ctx); err != nil {
		r.checkError(t, err)
		t.Fatal("owner service did not stop before reopen")
	}
	r.serviceClosed = true
	if err := r.manager.Close(ctx); err != nil {
		r.checkError(t, err)
		t.Fatal("owner manager did not close before reopen")
	}
	r.managerClosed = true
	r.reopened, err = vault.Load(r.path, r.password)
	r.checkError(t, err)
	if err != nil {
		t.Fatal("could not reopen the persisted production-KDF vault")
	}
	if !bytes.Equal(mustJSON(saved.Directory.RemoteMCP.JackBindings), mustJSON(r.reopened.RemoteMCP.Metadata().JackBindings)) {
		t.Fatal("owner RPC binding summary differs from the persisted and reopened summary")
	}
	assertNativeJackBindingMetadata(t, r.reopened.RemoteMCP.Metadata(), r.accountID, r.remoteServerID, r.sshServerID, "enroll", "native-owner-jack-audience", r.gateway.port(), r.userKID, jack.KeyID(r.gateway.serverPub))
}

func TestNativeOwnerFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance runs in native GitHub CI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "store")
	root, err := ownerfs.MakeRoot(path)
	must(t, err)
	must(t, root.Close())
	store, err := appstoreentry.Open(path)
	must(t, err)
	defer store.Close()
	dev, ino, err := store.Identity()
	must(t, err)
	binding := authority(t, header(t), dev, ino)
	password := []byte("synthetic native production installation password")
	defer clear(password)
	encoded, err := appstorecrypto.NewInstallation(ctx, binding.Header, password, binding)
	must(t, err)
	defer clear(encoded)
	must(t, store.Install(encoded))
	loaded, digest, err := store.Load()
	must(t, err)
	defer clear(loaded)
	if !bytes.Equal(encoded, loaded) {
		t.Fatal("native binding changed encrypted bytes")
	}
	installation, err := appstorecrypto.UnlockInstallation(ctx, loaded, password)
	must(t, err)
	defer installation.Close()
	if !installation.DirectoryMatches(dev, ino) {
		t.Fatal("native installation lost directory binding")
	}
	file, err := store.Root()
	must(t, err)
	directory, err := appstorefile.Open(file, binding.Header.StoreID())
	must(t, file.Close())
	must(t, err)
	defer directory.Close()
	_, transport, err := installation.Writer(directory)
	must(t, err)
	create, err := appstoreanchorrequest.NewCreate(binding.Header.StoreID())
	must(t, err)
	reply, _, err := transport.Submit(ctx, create)
	must(t, err)
	must(t, transport.Close())
	if reply.Outcome() != appstoreanchorreply.Committed {
		t.Fatal("synthetic anchor genesis was not committed")
	}
	owner, err := appstorecrypto.NewOwnerEditor(ctx, installation, directory)
	must(t, err)
	defer owner.Close()
	value := []byte("synthetic first native owner secret value")
	object, err := owner.Add("text/plain", value)
	must(t, err)
	first, err := owner.Commit(ctx)
	must(t, err)
	if len(first.Refs) != 1 || first.State.Sequence() != 1 {
		t.Fatal("native first commit metadata changed")
	}
	verifySnapshot(t, ctx, installation, directory, first, value)
	verifyPinnedCopy(t, ctx, installation, directory, first)
	must(t, owner.Close())
	owner, err = appstorecrypto.NewOwnerEditor(ctx, installation, directory)
	must(t, err)
	defer owner.Close()
	metadata := owner.Objects()
	if len(metadata) != 1 || metadata[0].ObjectID != object || metadata[0].Reference != first.Refs[0] || metadata[0].Length != uint64(len(value)) || metadata[0].Pending {
		t.Fatal("native reopen lost authenticated owner metadata")
	}
	updated := []byte("synthetic updated native owner secret value")
	must(t, owner.Update(object, updated))
	second, err := owner.Commit(ctx)
	must(t, err)
	if len(second.Refs) != 1 || second.State.Sequence() != 2 || second.Refs[0] == first.Refs[0] || second.Refs[0].ObjectID() != object {
		t.Fatal("native update reused or lost immutable reference")
	}
	verifySnapshot(t, ctx, installation, directory, second, updated)
	must(t, owner.Close())
	owner, err = appstorecrypto.NewOwnerEditor(ctx, installation, directory)
	must(t, err)
	defer owner.Close()
	metadata = owner.Objects()
	if len(metadata) != 1 || metadata[0].Length != uint64(len(updated)) || metadata[0].Reference != second.Refs[0] {
		t.Fatal("native update did not survive owner reopen")
	}
	unchanged, err := owner.Commit(ctx)
	must(t, err)
	if unchanged.EncodedHash != second.EncodedHash || unchanged.State.Hash() != second.State.Hash() {
		t.Fatal("read-only owner commit changed native snapshot")
	}
	must(t, owner.Remove(object))
	third, err := owner.Commit(ctx)
	must(t, err)
	if len(third.Refs) != 0 || third.State.Sequence() != 3 {
		t.Fatal("native deletion commit changed")
	}
	must(t, owner.Close())
	owner, err = appstorecrypto.NewOwnerEditor(ctx, installation, directory)
	must(t, err)
	defer owner.Close()
	if len(owner.Objects()) != 0 {
		t.Fatal("native deletion was not persisted")
	}
	verifySnapshot(t, ctx, installation, directory, first, value)
	verifySnapshot(t, ctx, installation, directory, second, updated)
	must(t, store.VerifyUnchanged(digest))
	t.Run("owner-rpc", func(t *testing.T) { verifyOwnerRPC(t, ctx) })
	t.Run("import-plan", func(t *testing.T) { verifyImportPlanAdmission(t, ctx) })
	must(t, owner.Close())
	must(t, directory.Close())
	must(t, installation.Close())
	must(t, store.Close())
	t.Run("guard-linked", func(t *testing.T) { verifyLinkedGuardAdmission(t, ctx, path, binding.Header.StoreID(), password) })
}

func verifySnapshot(t *testing.T, ctx context.Context, installation *appstorecrypto.Installation, directory *appstorefile.Directory, commit appstorecrypto.SnapshotCommit, value []byte) {
	t.Helper()
	tx, err := directory.Lock()
	must(t, err)
	defer tx.Close()
	file, err := tx.OpenSnapshot(commit.State.CommittedSnapshotID())
	must(t, err)
	defer file.Close()
	expected := appstorecrypto.ExpectedSnapshot{StoreID: commit.State.StoreID(), SnapshotID: commit.State.CommittedSnapshotID(), EncodedHash: commit.EncodedHash}
	check, err := installation.CheckSnapshot(ctx, file, expected)
	must(t, err)
	if !check.Valid() || check.EncodedHash() != commit.EncodedHash {
		t.Fatal("native encrypted snapshot failed authenticated readback")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := io.ReadAll(io.LimitReader(file, int64(check.Header().EncodedSize())+1))
	must(t, err)
	if uint64(len(ciphertext)) != check.Header().EncodedSize() || bytes.Contains(ciphertext, value) {
		t.Fatal("native snapshot exposed plaintext or changed framing")
	}
}

func TestNativeOwnerApprovalProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance runs in native GitHub CI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	root := t.TempDir()
	path := filepath.Join(root, "approval-vault.ktav")
	password := []byte("synthetic native approval profile password")
	defer clear(password)
	appDir := filepath.Join(root, "application")
	must(t, os.Mkdir(appDir, 0700))
	descriptor := filepath.Join(appDir, "ssjack-app.json")
	writeDescriptor := func(executable string) {
		t.Helper()
		data := []byte(`{"format":"ssjack-app-v1","name":"approval-app","launch":{"executable":"` + executable + `"}}`)
		must(t, os.WriteFile(descriptor, data, 0600))
	}
	writeDescriptor("/not-run")
	scan := discovery.Scan(root)
	if len(scan.Candidates) != 1 {
		t.Fatalf("fixture discovery candidates=%d", len(scan.Candidates))
	}
	candidate := scan.Candidates[0]
	canonical := candidate.CanonicalPath
	firstHash := hex.EncodeToString(candidate.Fingerprint[:])
	v := vault.NewDirectory()
	must(t, vault.CreateWithRecords(ctx, path, v, password))
	v.Close()
	manager, err := ownerdb.Open(ctx, path, password)
	must(t, err)
	defer manager.Discard()
	service, err := ownerservice.Start(ctx, manager, ownerservice.DefaultVerifier())
	must(t, err)
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if err := service.Close(cleanup); err != nil {
			t.Error("owner service did not stop safely")
		}
	}()
	binding, err := manager.OwnerBinding()
	must(t, err)
	connection, err := ownerlocal.Dial(ctx, path)
	must(t, err)
	defer connection.Close()
	packet, err := manager.LocalOwnerPeer(binding)
	must(t, err)
	client, err := ownerrpc.Attach(ctx, connection, packet)
	must(t, err)
	defer client.Close()

	snapshot, err := client.Execute(ctx, ownerpacket.Command{Operation: "snapshot"})
	must(t, err)
	if snapshot.Status.Database.Pending || snapshot.Status.Database.Err != nil {
		t.Fatal("authenticated ready snapshot was not durable")
	}
	approvalFiles := func() []string {
		t.Helper()
		entries, err := os.ReadDir(filepath.Dir(path))
		must(t, err)
		prefix, suffix := filepath.Base(path)+".approval-snapshot-", ".ssjack.ktav"
		var files []string
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), suffix) {
				files = append(files, entry.Name())
			}
		}
		return files
	}
	preApprovalDigest := snapshot.CipherDigest
	if preApprovalDigest == ([32]byte{}) {
		t.Fatal("pre-approval snapshot has no ciphertext digest")
	}
	revision := snapshot.Status.Database.Revision
	change := ownerpacket.ApprovalChange{ApplicationName: candidate.Name, ApplicationPath: canonical, ReviewedHash: firstHash}
	snapshot, err = client.Execute(ctx, ownerpacket.Command{Operation: "approve_application", Revision: &revision, Approval: &change})
	must(t, err)
	if snapshot.Status.Database.Revision <= revision {
		t.Fatal("approval did not advance database revision")
	}
	if snapshot.Status.Database.SavedRevision != snapshot.Status.Database.Revision {
		t.Fatal("approval saved revision does not match new revision")
	}
	if snapshot.CipherDigest == preApprovalDigest {
		t.Fatal("approval did not change ciphertext digest")
	}
	if len(snapshot.Directory.Approvals) != 1 {
		t.Fatal("approval was not visible in owner RPC snapshot")
	}
	approval := snapshot.Directory.Approvals[0]
	if approval.Name != candidate.Name || approval.Path != canonical || approval.Hash != firstHash || approval.Route != "" {
		t.Fatalf("approval metadata mismatch: %+v", approval)
	}
	if snapshot.Status.Database.SavedRevision != snapshot.Status.Database.Revision || snapshot.Status.Pending || snapshot.Status.Err != nil || snapshot.Status.Database.Pending || snapshot.Status.Database.Err != nil || snapshot.Status.Busy {
		t.Fatal("approval reply did not report durable state")
	}
	firstSnapshots := approvalFiles()
	if len(firstSnapshots) != 1 {
		t.Fatalf("first approval produced %d encrypted evidence snapshots", len(firstSnapshots))
	}
	firstSnapshotBytes, err := os.ReadFile(filepath.Join(filepath.Dir(path), firstSnapshots[0]))
	must(t, err)
	if sha256.Sum256(firstSnapshotBytes) != preApprovalDigest {
		t.Fatal("approval snapshot bytes differ from pre-approval vault ciphertext")
	}

	writeDescriptor("/not-run-changed")
	changed := discovery.Scan(root)
	if len(changed.Candidates) != 1 {
		t.Fatalf("changed fixture discovery candidates=%d", len(changed.Candidates))
	}
	secondHash := hex.EncodeToString(changed.Candidates[0].Fingerprint[:])
	if secondHash == firstHash {
		t.Fatal("changed descriptor retained the reviewed fingerprint")
	}
	unchangedState := func(baselineRevision uint64, baselineDigest [32]byte) {
		t.Helper()
		current, err := client.Execute(ctx, ownerpacket.Command{Operation: "snapshot"})
		must(t, err)
		if current.Status.Database.Revision != baselineRevision {
			t.Fatal("refused approval changed database revision")
		}
		if current.CipherDigest != baselineDigest {
			t.Fatal("refused approval changed ciphertext digest")
		}
		if len(current.Directory.Approvals) != 1 {
			t.Fatal("refused approval changed RPC approval state")
		}
		got := current.Directory.Approvals[0]
		if got.Name != candidate.Name || got.Path != canonical || got.Hash != firstHash || got.Route != "" {
			t.Fatalf("refused approval changed RPC approval record: %+v", got)
		}
		snapshot = current
	}
	revision = snapshot.Status.Database.Revision
	baselineDigest := snapshot.CipherDigest
	changedChange := ownerpacket.ApprovalChange{ApplicationName: candidate.Name, ApplicationPath: canonical, ReviewedHash: secondHash}
	if _, err := client.Execute(ctx, ownerpacket.Command{Operation: "approve_application", Revision: &revision, Approval: &changedChange}); !errors.Is(err, ownerpacket.ErrReviewStale) {
		t.Fatalf("replacement without live replaces_hash: got %v, want typed review-stale", err)
	}
	unchangedState(revision, baselineDigest)
	changedChange.ReplacesHash = strings.Repeat("f", 64)
	revision = snapshot.Status.Database.Revision
	baselineDigest = snapshot.CipherDigest
	if _, err := client.Execute(ctx, ownerpacket.Command{Operation: "approve_application", Revision: &revision, Approval: &changedChange}); !errors.Is(err, ownerpacket.ErrReviewStale) {
		t.Fatalf("replacement with wrong replaces_hash: got %v, want typed review-stale", err)
	}
	unchangedState(revision, baselineDigest)
	changedChange.ReplacesHash = firstHash
	changedChange.ReviewedHash = firstHash
	revision = snapshot.Status.Database.Revision
	baselineDigest = snapshot.CipherDigest
	if _, err := client.Execute(ctx, ownerpacket.Command{Operation: "approve_application", Revision: &revision, Approval: &changedChange}); !errors.Is(err, ownerpacket.ErrReviewStale) {
		t.Fatalf("stale reviewed descriptor hash: got %v, want typed review-stale", err)
	}
	unchangedState(revision, baselineDigest)

	changedChange.ReviewedHash = secondHash
	revision = snapshot.Status.Database.Revision
	baselineDigest = snapshot.CipherDigest
	snapshot, err = client.Execute(ctx, ownerpacket.Command{Operation: "approve_application", Revision: &revision, Approval: &changedChange})
	must(t, err)
	if snapshot.Status.Database.Revision <= revision {
		t.Fatal("replacement approval did not advance database revision")
	}
	if snapshot.Status.Database.SavedRevision != snapshot.Status.Database.Revision {
		t.Fatal("replacement approval saved revision does not match new revision")
	}
	if snapshot.CipherDigest == baselineDigest {
		t.Fatal("replacement approval did not change ciphertext digest")
	}
	if len(snapshot.Directory.Approvals) != 1 || snapshot.Directory.Approvals[0].Name != candidate.Name || snapshot.Directory.Approvals[0].Path != canonical || snapshot.Directory.Approvals[0].Hash != secondHash || snapshot.Directory.Approvals[0].Route != "" {
		t.Fatal("replacement approval did not publish the changed descriptor hash through RPC")
	}
	revision = snapshot.Status.Database.Revision
	baselineDigest = snapshot.CipherDigest
	revoke := ownerpacket.ApprovalChange{ApplicationName: candidate.Name, ReviewedHash: secondHash, ReplacesHash: secondHash}
	snapshot, err = client.Execute(ctx, ownerpacket.Command{Operation: "revoke_application", Revision: &revision, Approval: &revoke})
	must(t, err)
	if snapshot.Status.Database.Revision <= revision {
		t.Fatal("revoke did not advance database revision")
	}
	if snapshot.Status.Database.SavedRevision != snapshot.Status.Database.Revision {
		t.Fatal("revoke saved revision does not match new revision")
	}
	if snapshot.CipherDigest == baselineDigest {
		t.Fatal("revoke did not change ciphertext digest")
	}
	pollCtx, cancelPoll := context.WithTimeout(ctx, 30*time.Second)
	defer cancelPoll()
	for {
		snapshot, err = client.Execute(pollCtx, ownerpacket.Command{Operation: "snapshot"})
		if pollCtx.Err() != nil {
			t.Fatal("revoke durability poll timed out")
		}
		if err != nil {
			t.Fatal(err)
		}
		if snapshot.Status.Database.SavedRevision == snapshot.Status.Database.Revision && !snapshot.Status.Pending && snapshot.Status.Err == nil && !snapshot.Status.Database.Pending && snapshot.Status.Database.Err == nil && !snapshot.Status.Busy {
			break
		}
		select {
		case <-pollCtx.Done():
			t.Fatal("revoke durability poll timed out")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if len(snapshot.Directory.Approvals) != 0 {
		t.Fatal("revoke left an approval record in owner RPC metadata")
	}
}
