package mcpgrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// grantRecord builds one schema-valid captured record through a real directory
// so identifiers, revisions and validation match production records.
func grantRecord(t *testing.T, endpoint, kind, username string, secret []byte, headers ...mcpdirectory.Header) (Record, mcpdirectory.Binding) {
	t.Helper()
	directory := mcpdirectory.New()
	t.Cleanup(directory.Clear)
	server, err := directory.AddServer("fixed", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	account := mcpdirectory.Account{ServerID: server, Name: "account", Enabled: true, Auth: mcpdirectory.Authentication{Kind: kind, Username: username, Secret: secret}, Headers: headers}
	id, err := directory.AddAccount(account)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := directory.CurrentBinding(id)
	if err != nil {
		t.Fatal(err)
	}
	return Record{ServerID: binding.ServerID, AccountID: id, Server: directory.Servers[server], Account: directory.Accounts[id]}, binding
}

func grantContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestJackBindingCaptureOwnsAndClearsWithoutProjectionLeaks(t *testing.T) {
	record, _ := grantRecord(t, "https://mcp.example.org/mcp", "none", "", nil)
	seed := bytes.Repeat([]byte{0x6d}, ed25519.SeedSize)
	key := bytes.Repeat([]byte{0x73}, ed25519.PublicKeySize)
	binding := mcpdirectory.JackBinding{Seed: seed, ServerKey: key, UserKID: "private-user-kid", ServerKID: "private-server-kid", Generation: bytes.Repeat([]byte{0x21}, 16)}
	wrapped := WithJackBinding(record, binding)
	capture, err := NewCapture(context.Background(), "private", 1, [32]byte{9}, []Record{wrapped})
	wrapped.ClearJackBinding()
	if err != nil {
		t.Fatal(err)
	}
	clear(seed)
	clear(key)
	owned := capture.records[record.AccountID].jackBinding
	if owned == nil || owned.Seed[0] != 0x6d || owned.ServerKey[0] != 0x73 {
		t.Fatal("capture did not own binding buffers")
	}
	bindingView := mcpdirectory.JackBinding{Seed: owned.Seed, ServerKey: owned.ServerKey, UserKID: "private-user-kid", ServerKID: "private-server-kid", Generation: owned.Generation}
	for _, formatted := range []string{
		fmt.Sprintf("%v", capture.records[record.AccountID]),
		fmt.Sprintf("%+v", capture.records[record.AccountID]),
		fmt.Sprintf("%#v", capture.records[record.AccountID]),
		fmt.Sprintf("%x", capture.records[record.AccountID]),
		fmt.Sprintf("%v", bindingView),
		fmt.Sprintf("%+v", bindingView),
		fmt.Sprintf("%#v", bindingView),
		fmt.Sprintf("%x", bindingView),
	} {
		if strings.Contains(formatted, "private-user-kid") || strings.Contains(formatted, "private-server-kid") || strings.Contains(formatted, "6d6d") {
			t.Fatal("format exposed private binding")
		}
	}
	encoded, err := json.Marshal(capture.records[record.AccountID])
	bindingJSON, bindingErr := json.Marshal(bindingView)
	if err != nil || bindingErr != nil || strings.Contains(string(encoded), "private-user-kid") || strings.Contains(string(encoded), "6d6d") || strings.Contains(string(bindingJSON), "private-user-kid") || strings.Contains(string(bindingJSON), "6d6d") {
		t.Fatal("JSON exposed private binding")
	}
	if err := capture.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if owned.Seed != nil || owned.ServerKey != nil || owned.Generation != nil {
		t.Fatal("capture close did not clear binding secrets")
	}
}

type capturedMint struct {
	label string
}

func (capturedMint) TakeTransport() (mcp.Transport, error)       { return nil, ErrGrant }
func (capturedMint) OutputGuard() (*outputguard.Snapshot, error) { return outputguard.New(nil) }
func (capturedMint) Close(context.Context) error                 { return nil }

func TestJackRecordWithoutSignedMintRefusesWithoutGenericMint(t *testing.T) {
	record, binding := grantRecord(t, "https://mcp.example.org/mcp", "none", "", nil)
	secret := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
	capture, err := NewCapture(context.Background(), "private", 1, [32]byte{8}, []Record{WithJackBinding(record, mcpdirectory.JackBinding{Seed: secret})})
	if err != nil {
		t.Fatal(err)
	}
	owned := capture.records[record.AccountID].jackBinding
	if owned == nil || owned.Seed[0] != 0x44 {
		t.Fatal("capture did not own Jack seed")
	}
	retainedSeed := owned.Seed
	genericCalls := 0
	capture.mint = func(context.Context, Record) (MintedUpstream, error) {
		genericCalls++
		return capturedMint{}, nil
	}
	launch, err := capture.Issue(grantContext(t), "private", 1, []mcpdirectory.Binding{binding})
	if launch != nil || err != ErrGrant || genericCalls != 0 {
		t.Fatal("Jack record used generic mint fallback or was admitted")
	}
	if retainedSeed[0] != 0 {
		t.Fatal("no-signed-mint refusal retained capture key bytes")
	}
	if err := capture.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMixedMintSelectionOrderIndependentBindingAndSecretClear(t *testing.T) {
	genericRecord, genericBinding := grantRecord(t, "https://mcp.example.org/generic", "none", "", nil)
	signedRecord, signedBinding := grantRecord(t, "https://mcp.example.org/signed", "none", "", nil)
	seed := bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)
	jackBinding := mcpdirectory.JackBinding{Seed: seed, ServerKey: bytes.Repeat([]byte{0x6b}, ed25519.PublicKeySize), Generation: bytes.Repeat([]byte{0x7c}, 16)}
	capture, err := NewCapture(context.Background(), "private", 1, [32]byte{7}, []Record{genericRecord, WithJackBinding(signedRecord, jackBinding)})
	if err != nil {
		t.Fatal(err)
	}
	clear(seed)
	var order []string
	callbackOwnedCopy := false
	capture.mint = func(context.Context, Record) (MintedUpstream, error) {
		order = append(order, "generic")
		return capturedMint{"generic"}, nil
	}
	if err := capture.SetSignedMint(func(_ context.Context, record Record, got mcpdirectory.JackBinding) (MintedUpstream, error) {
		order = append(order, "signed")
		owned := capture.records[signedBinding.AccountID].jackBinding
		callbackOwnedCopy = len(got.Seed) != 0 && &got.Seed[0] != &owned.Seed[0]
		got.Clear()
		if record.AccountID != signedBinding.AccountID {
			return nil, ErrGrant
		}
		return capturedMint{"signed"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	launch, err := capture.Issue(grantContext(t), "private", 1, []mcpdirectory.Binding{genericBinding, signedBinding})
	if err != nil || launch == nil || strings.Join(order, ",") != "generic,signed" {
		t.Fatal("mixed mint did not preserve binding order")
	}
	owned := capture.records[signedBinding.AccountID].jackBinding
	if !callbackOwnedCopy {
		t.Fatal("signed callback did not receive an independently owned binding copy")
	}
	if err := launch.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := capture.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if owned.Seed != nil || owned.ServerKey != nil || owned.Generation != nil {
		t.Fatal("capture close did not clear owned key buffers")
	}
	_ = owned
}

func TestNewCaptureOwnsCapturedCredentialsIndependentlyOfCallerBuffers(t *testing.T) {
	record, binding := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
	ctx := grantContext(t)
	capture, err := NewCapture(ctx, "synthetic", 3, [32]byte{7}, []Record{record})
	if err != nil || capture == nil {
		t.Fatal("schema-valid capture was refused")
	}
	// Mutate the caller-side copies after admission: an owned capture must be
	// unaffected by buffer clearing and later directory-shaped edits.
	clear(record.Account.Auth.Secret)
	record.Account.Auth.Secret = nil
	record.Server.Revision++
	record.Server.Enabled = false
	launch, err := capture.Issue(ctx, "synthetic", 3, []mcpdirectory.Binding{binding})
	if err != nil || launch == nil {
		t.Fatal("owned capture lost the credential after caller buffer mutation")
	}
	snapshot, err := launch.Guard()
	if err != nil || snapshot == nil {
		t.Fatal("launch refused its output guard")
	}
	var output bytes.Buffer
	writer, err := outputguard.NewWriter(snapshot, &output)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []byte("synthetic-private-auth") {
		if _, err := writer.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil || output.String() != outputguard.Marker {
		t.Fatal("capture guard lost the owned credential literal")
	}
	capture.Close(ctx)
	if err := launch.Close(ctx); err != nil {
		t.Fatal("launch cleanup failed")
	}
}

func TestNewCaptureRefusesInvalidOrUnownedRecordSets(t *testing.T) {
	base, _ := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
	oversized := make([]Record, 0, 17)
	for index := 0; index < 17; index++ {
		record, _ := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
		oversized = append(oversized, record)
	}
	a, _ := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
	b, _ := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
	ctx := grantContext(t)
	b.ServerID = a.ServerID
	b.Account.ServerID = a.ServerID
	b.Server.Revision = a.Server.Revision + 1
	cases := []struct {
		name    string
		profile string
		digest  [32]byte
		records []Record
	}{
		{"empty-profile", "", [32]byte{7}, []Record{base}},
		{"oversized-profile", strings.Repeat("x", 65), [32]byte{7}, []Record{base}},
		{"zero-digest", "synthetic", [32]byte{}, []Record{base}},
		{"nil-records", "synthetic", [32]byte{7}, nil},
		{"empty-records", "synthetic", [32]byte{7}, []Record{}},
		{"oversized-selection", "synthetic", [32]byte{7}, oversized},
		{"duplicate-account", "synthetic", [32]byte{7}, []Record{base, {ServerID: base.ServerID, AccountID: base.AccountID, Server: base.Server, Account: base.Account}}},
		{"conflicting-server", "synthetic", [32]byte{7}, []Record{a, b}},
	}
	mutated := []struct {
		name   string
		change func(*Record)
	}{
		{"disabled-account", func(r *Record) { r.Account.Enabled = false }},
		{"disabled-server", func(r *Record) { r.Server.Enabled = false }},
		{"account-server-mismatch", func(r *Record) { r.Account.ServerID = "other" }},
		{"zero-server-revision", func(r *Record) { r.Server.Revision = 0 }},
		{"empty-endpoint", func(r *Record) { r.Server.URL = "" }},
		{"invalid-auth-kind", func(r *Record) { r.Account.Auth.Kind = "oauth" }},
		{"empty-account-id", func(r *Record) { r.AccountID = "" }},
		{"oversized-account-id", func(r *Record) { r.AccountID = strings.Repeat("x", 65) }},
	}
	for _, test := range mutated {
		record := base
		test.change(&record)
		cases = append(cases, struct {
			name    string
			profile string
			digest  [32]byte
			records []Record
		}{test.name, "synthetic", [32]byte{7}, []Record{record}})
	}
	for _, test := range cases {
		capture, err := NewCapture(ctx, test.profile, 3, test.digest, test.records)
		if capture != nil || err != ErrGrant {
			t.Fatalf("case %s: invalid record set was admitted", test.name)
		}
	}
	bounded := make([]Record, 0, 16)
	for index := 0; index < 16; index++ {
		record, _ := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-private-auth"))
		bounded = append(bounded, record)
	}
	capture, err := NewCapture(ctx, "synthetic", 3, [32]byte{7}, bounded)
	if err != nil || capture == nil {
		t.Fatal("full bounded selection was refused")
	}
	capture.Close(ctx)
}

func TestCaptureIssuePreflightRefusalsDoNotConsumeTheCapture(t *testing.T) {
	recordA, bindingA := grantRecord(t, "https://mcp.example.org/mcp", "bearer", "", []byte("synthetic-a"))
	recordB, bindingB := grantRecord(t, "https://mcp.example.org/mcp", "basic", "owner", []byte("synthetic-b"))
	ctx := grantContext(t)
	capture, err := NewCapture(ctx, "synthetic", 3, [32]byte{7}, []Record{recordA, recordB})
	if err != nil || capture == nil {
		t.Fatal("valid capture was refused")
	}
	ctx = grantContext(t)
	staleServer := bindingA
	staleServer.ServerRevision++
	staleAccount := bindingA
	staleAccount.AccountRevision++
	swapped := bindingB
	swapped.ServerID = bindingA.ServerID
	oversized := append([]mcpdirectory.Binding{}, bindingA, bindingB)
	for index := 0; index < 15; index++ {
		oversized = append(oversized, bindingA)
	}
	refusals := []struct {
		name     string
		profile  string
		revision uint64
		bindings []mcpdirectory.Binding
	}{
		{"wrong-profile", "other", 3, []mcpdirectory.Binding{bindingA}},
		{"wrong-revision", "synthetic", 4, []mcpdirectory.Binding{bindingA}},
		{"nil-bindings", "synthetic", 3, nil},
		{"empty-bindings", "synthetic", 3, []mcpdirectory.Binding{}},
		{"duplicate", "synthetic", 3, []mcpdirectory.Binding{bindingA, bindingA}},
		{"unknown-account", "synthetic", 3, []mcpdirectory.Binding{{ServerID: bindingA.ServerID, AccountID: "unknown", ServerRevision: 1, AccountRevision: 1}}},
		{"stale-server", "synthetic", 3, []mcpdirectory.Binding{staleServer}},
		{"stale-account", "synthetic", 3, []mcpdirectory.Binding{staleAccount}},
		{"swapped-server", "synthetic", 3, []mcpdirectory.Binding{swapped}},
		{"oversized", "synthetic", 3, oversized},
	}
	for _, test := range refusals {
		launch, err := capture.Issue(ctx, test.profile, test.revision, test.bindings)
		if launch != nil || err != ErrGrant {
			t.Fatalf("case %s: preflight mismatch was admitted", test.name)
		}
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if launch, err := capture.Issue(cancelled, "synthetic", 3, []mcpdirectory.Binding{bindingA}); launch != nil || err != ErrGrant {
		t.Fatal("cancelled context was admitted")
	}
	if launch, err := capture.Issue(nil, "synthetic", 3, []mcpdirectory.Binding{bindingA}); launch != nil || err != ErrGrant {
		t.Fatal("nil context was admitted")
	}
	var missing *Capture
	if launch, err := missing.Issue(ctx, "synthetic", 3, []mcpdirectory.Binding{bindingA}); launch != nil || err != ErrGrant {
		t.Fatal("nil capture was admitted")
	}
	launch, err := capture.Issue(ctx, "synthetic", 3, []mcpdirectory.Binding{bindingA, bindingB})
	if err != nil || launch == nil {
		t.Fatal("preflight refusals consumed the capture")
	}
	if err := launch.Close(ctx); err != nil {
		t.Fatal("launch cleanup failed")
	}
	capture.Close(ctx)
	if launch, err := capture.Issue(ctx, "synthetic", 3, []mcpdirectory.Binding{bindingA, bindingB}); launch != nil || err != ErrGrant {
		t.Fatal("closed capture was reused")
	}
}
