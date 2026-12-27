package ownerpacket

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
)

func syntheticBindingSummary(id string) mcpdirectory.JackBindingMetadata {
	raw := make([]byte, 40)
	binary.BigEndian.PutUint64(raw[:8], 3)
	for i := 8; i < len(raw); i++ {
		raw[i] = byte(i)
	}
	return mcpdirectory.JackBindingMetadata{AccountID: id, ServerID: strings.Repeat("01", 16), SSHServerID: strings.Repeat("02", 16), SSHAccount: "main", Audience: "gateway", Port: 12000, Era: "legacy", UserKID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), ServerKID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), Revision: 3, Token: base64.RawURLEncoding.EncodeToString(raw)}
}

func TestJackBindingSummaryReplyStrictValidationAndBounds(t *testing.T) {
	first := syntheticBindingSummary(strings.Repeat("03", 16))
	second := syntheticBindingSummary(strings.Repeat("04", 16))
	valid := Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: []mcpdirectory.JackBindingMetadata{first, second}}}}
	if !valid.valid() {
		t.Fatal("valid binding summary reply rejected")
	}
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Reply
	if err := json.Unmarshal(encoded, &decoded); err != nil || !decoded.valid() {
		t.Fatal("binding summary strict round trip failed")
	}
	bad := []mcpdirectory.JackBindingMetadata{first, first}
	bad = append(bad, first)
	bad[2].Token += "="
	bad[1].AccountID = strings.Repeat("00", 16)
	bad[0].Revision++
	bad[0].Audience = "bad\nvalue"
	for _, summary := range bad {
		if (Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: []mcpdirectory.JackBindingMetadata{summary}}}}).valid() {
			t.Fatal("malformed binding summary accepted")
		}
	}
	duplicate := first
	if (Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: []mcpdirectory.JackBindingMetadata{first, duplicate}}}}).valid() {
		t.Fatal("duplicate binding account ID accepted")
	}
	if raw, err := json.Marshal(Reply{}); err != nil || bytes.Contains(raw, []byte("JackBindings")) {
		t.Fatal("an unbound snapshot changed its wire shape")
	}
	many := make([]mcpdirectory.JackBindingMetadata, mcpdirectory.MaxAccounts+1)
	for i := range many {
		many[i] = syntheticBindingSummary(fmt.Sprintf("%032x", i+1))
	}
	if !(Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: many[:mcpdirectory.MaxAccounts]}}}).valid() {
		t.Fatal("binding summary list at the limit rejected")
	}
	if (Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: many}}}).valid() {
		t.Fatal("oversized binding summary list accepted")
	}
}

func TestJackBindingSummaryUnknownFieldRejectedAfterAuthenticatedOpen(t *testing.T) {
	server, client, _ := unitPeers(t)
	handshake(t, server, client)
	request, err := client.Command(Command{Operation: "snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.OpenCommand(request); err != nil {
		t.Fatal(err)
	}
	summary := syntheticBindingSummary(strings.Repeat("03", 16))
	encoded, err := server.Reply(Reply{Metadata: Metadata{RemoteMCP: mcpdirectory.Metadata{JackBindings: []mcpdirectory.JackBindingMetadata{summary}}}})
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := server.peer.key.Open(encoded)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plaintext)
	needle := []byte(`"Token":"` + summary.Token + `"}`)
	position := bytes.Index(plaintext, needle)
	if position < 0 {
		t.Fatal("canonical binding summary token terminator missing")
	}
	replacement := []byte(`"Token":"` + summary.Token + `","unknown":true}`)
	mutated := make([]byte, 0, len(plaintext)+len(replacement)-len(needle))
	mutated = append(mutated, plaintext[:position]...)
	mutated = append(mutated, replacement...)
	mutated = append(mutated, plaintext[position+len(needle):]...)
	rewritten, err := server.peer.key.Seal(mutated)
	clear(mutated)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := open(client.peer.key, rewritten)
	packet.clear()
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("authenticated unknown summary field returned %v, want fixed protocol refusal", err)
	}
}

func TestRotationCommandUnionIsClosedAndIdentityBound(t *testing.T) {
	revision := uint64(0)
	id := strings.Repeat("01", 16)
	valid := []Command{
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "prepare", ServerID: id, Account: "deploy"}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "install", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "verify", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "commit", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "cancel", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "abandon", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "retire", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "recover", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "archive", ID: id, PlanID: 7}},
	}
	for _, command := range valid {
		if !command.Valid() {
			t.Fatalf("valid rotation operation %q rejected", command.Rotation.Action)
		}
	}
	invalid := []Command{
		{Operation: "rotation", Rotation: valid[0].Rotation},
		{Operation: "rotation", Revision: &revision, Plan: 7, Rotation: valid[1].Rotation},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "install", ID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "prepare", ServerID: "../etc/passwd", Account: "deploy"}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "install", ID: id, PlanID: 7, ServerID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "install", ID: strings.Repeat("00", 16), PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "delete", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "archive", ID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "abandon", ID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "retire", ID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "retire", ID: id, PlanID: 7, Account: "deploy"}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "abandon", ID: id, PlanID: 7, ServerID: id}},
		{Operation: "rotation", Revision: &revision, Plan: 7, Rotation: &Rotation{Action: "archive", ID: id, PlanID: 7}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "archive", ID: id, PlanID: 7, ServerID: id}},
		{Operation: "rotation", Revision: &revision, Rotation: &Rotation{Action: "archive", ID: id, PlanID: 7, Account: "deploy"}},
		{Operation: "rotation", Rotation: &Rotation{Action: "archive", ID: id, PlanID: 7}},
	}
	for _, command := range invalid {
		if command.Valid() {
			t.Fatal("invalid rotation operation entered the packet union")
		}
	}
}

func rotationInfo(phase string) *RotationMetadata {
	return &RotationMetadata{ID: strings.Repeat("01", 16), Phase: phase, ServerID: strings.Repeat("02", 16), Account: "deploy", Profile: "profile", PlanID: 1, BaseRevision: 7, Address: "host.invalid:22", User: "deploy", Usage: "human", OldPublic: []byte("old"), NewPublic: []byte("new"), HostKeys: []string{"ssh-ed25519 AAAA"}}
}

func TestRotationMetadataAcceptsReloadedEpochAndAllPhases(t *testing.T) {
	for _, phase := range []string{"prepared", "attempting", "unknown", "added", "verified", "committed", "complete", "cancelled"} {
		info := rotationInfo(phase)
		if phase == "complete" {
			info.CommitDigest = strings.Repeat("a", 64)
		}
		if phase == "cancelled" {
			info.OldPublic, info.NewPublic = nil, nil
			info.Address, info.User, info.Usage, info.HostKeys = "", "", "", nil
		}
		reply := Reply{Status: Status{Revision: 0, SavedRevision: 0, CipherDigest: [32]byte{9}}, Rotation: info}
		if !reply.valid() {
			t.Fatalf("phase %q rejected after revision epoch reset", phase)
		}
	}
	complete := rotationInfo("complete")
	complete.CommitDigest = strings.Repeat("a", 64)
	if !(Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: complete}).valid() {
		t.Fatal("completed proof with persisted revision zero was rejected")
	}
	archived := &RotationMetadata{ID: strings.Repeat("01", 16), Phase: "archived", ServerID: strings.Repeat("02", 16), Account: "deploy", Profile: "profile", PlanID: 9, BaseRevision: 7, CommitRevision: 0, CommitDigest: strings.Repeat("a", 64), RecoveryPath: "rotation-recovery.vault", RecoveryDigest: strings.Repeat("b", 64)}
	if !(Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: archived}).valid() {
		t.Fatal("archived receipt with an epoch-zero commit revision was rejected")
	}
	encoded, err := json.Marshal(Reply{Rotation: archived})
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range [][]byte{[]byte(`"old_public"`), []byte(`"new_public"`), []byte(`"host_keys"`), []byte(`"address"`), []byte(`"user"`), []byte(`"usage"`)} {
		if bytes.Contains(encoded, forbidden) {
			t.Fatalf("archived receipt serialized forbidden metadata field %s", forbidden)
		}
	}
	for _, mutate := range []func(*RotationMetadata){
		func(r *RotationMetadata) { r.RecoveryPath = "" },
		func(r *RotationMetadata) { r.RecoveryPath = strings.Repeat("p", 4097) },
		func(r *RotationMetadata) { r.RecoveryDigest = strings.Repeat("0", 64) },
		func(r *RotationMetadata) { r.RecoveryDigest = strings.Repeat("B", 64) },
		func(r *RotationMetadata) { r.CommitDigest = strings.Repeat("0", 64) },
		func(r *RotationMetadata) { r.RecoveryPath = "bad\npath" },
		func(r *RotationMetadata) { r.Profile = strings.Repeat("p", 65) },
		func(r *RotationMetadata) { r.Phase = "archive-complete" },
		func(r *RotationMetadata) { r.OldPublic = []byte("sneaked-public") },
		func(r *RotationMetadata) { r.NewPublic = []byte("sneaked-public") },
		func(r *RotationMetadata) { r.HostKeys = []string{"sneaked-host-key"} },
		func(r *RotationMetadata) { r.Address = "sneaked-address" },
		func(r *RotationMetadata) { r.User = "sneaked-user" },
		func(r *RotationMetadata) { r.Usage = "both" },
	} {
		bad := *archived
		mutate(&bad)
		if (Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: &bad}).valid() {
			t.Fatal("malformed archived rotation metadata accepted")
		}
	}

	priorEpoch := rotationInfo("prepared")
	if !(Reply{Status: Status{Revision: 1, SavedRevision: 1, CipherDigest: [32]byte{9}}, Rotation: priorEpoch}).valid() {
		t.Fatal("prepared rotation based on a prior epoch was rejected")
	}
	commitOnly := rotationInfo("complete")
	commitOnly.CommitDigest, commitOnly.OldPublic, commitOnly.NewPublic = strings.Repeat("a", 64), nil, nil
	if (Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: commitOnly}).valid() {
		t.Fatal("complete metadata without retained public keys was accepted")
	}

	noKeys := rotationInfo("complete")
	noKeys.CommitDigest = strings.Repeat("a", 64)
	noKeys.OldPublic, noKeys.NewPublic = nil, nil
	if (Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: noKeys}).valid() {
		t.Fatal("completed rotation without retained public keys was accepted")
	}
}

func TestRotationMetadataRejectsMalformedClosedFields(t *testing.T) {
	for _, mutate := range []func(*RotationMetadata){
		func(r *RotationMetadata) { r.Phase = "install" },
		func(r *RotationMetadata) { r.ID = strings.Repeat("00", 16) },
		func(r *RotationMetadata) { r.ID = strings.Repeat("A1", 16) },
		func(r *RotationMetadata) { r.ServerID = "../path" },
		func(r *RotationMetadata) { r.HostKeys = make([]string, 17) },
		func(r *RotationMetadata) { r.OldPublic = nil },
		func(r *RotationMetadata) { r.Account = "" },
		func(r *RotationMetadata) { r.CommitDigest = strings.Repeat("0", 64); r.Phase = "complete" },
		func(r *RotationMetadata) { r.OldPublic = []byte("one-sided"); r.Phase = "cancelled" },
	} {
		info := rotationInfo("prepared")
		mutate(info)
		if (Reply{Status: Status{CipherDigest: [32]byte{9}}, Rotation: info}).valid() {
			t.Fatal("malformed rotation metadata accepted")
		}
	}
}

func TestHasDuplicateKeyRefusesRepeatedObjectKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		body      string
		duplicate bool
	}{
		"top level":               {`{"a":1,"a":2}`, true},
		"nested":                  {`{"x":{"b":{"c":1,"c":null}}}`, true},
		"in array object":         {`{"x":[{"k":1},{"k":2,"k":3}]}`, true},
		"secret body then null":   {`{"jack_binding":{"seed":"AA"},"jack_binding":null}`, true},
		"same key in two objects": {`{"a":{"k":1},"b":{"k":2}}`, false},
		"arrays and values":       {`{"a":[1,2,{"k":1}],"b":null,"c":"a"}`, false},
		"empty object":            {`{}`, false},
	} {
		if hasDuplicateKey([]byte(tc.body)) != tc.duplicate {
			t.Fatalf("%s: unexpected duplicate result", name)
		}
	}
}

func TestKeyReportRequestAndCodesAreValid(t *testing.T) {
	change := DirectoryChange{Action: "rename-server", Fields: [][]byte{[]byte("name")}, Report: true}
	if !change.Valid() {
		t.Fatal("a change that asks for key codes was refused")
	}
	for _, code := range []string{"key-unreadable", "key-format", "key-passphrase-required", "key-passphrase", "key-unencrypted-source"} {
		if !(Reply{ErrorCode: code}).valid() {
			t.Fatalf("%q is not a valid reply code", code)
		}
	}
}

func TestSessionCommandShape(t *testing.T) {
	revision := uint64(1)
	account := "0123456789abcdef0123456789abcdef"
	command := func(change *SessionChange, revision *uint64) Command {
		return Command{Operation: "session", Revision: revision, Session: change}
	}
	for name, valid := range map[string]Command{
		"list":   command(&SessionChange{Action: "list"}, &revision),
		"attach": command(&SessionChange{Action: "attach", AccountID: account}, &revision),
		"detach": command(&SessionChange{Action: "detach", AccountID: account}, &revision),
	} {
		if !valid.Valid() {
			t.Errorf("%s was refused", name)
		}
	}
	for name, invalid := range map[string]Command{
		"no revision":        command(&SessionChange{Action: "list"}, nil),
		"no body":            command(nil, &revision),
		"list of an account": command(&SessionChange{Action: "list", AccountID: account}, &revision),
		"attach of nothing":  command(&SessionChange{Action: "attach"}, &revision),
		"unknown action":     command(&SessionChange{Action: "replace", AccountID: account}, &revision),
		"two bodies":         {Operation: "session", Revision: &revision, Session: &SessionChange{Action: "list"}, Recovery: "retry-db"},
		"another operation":  {Operation: "flush", Session: &SessionChange{Action: "list"}},
	} {
		if invalid.Valid() {
			t.Errorf("%s was accepted", name)
		}
	}
}
