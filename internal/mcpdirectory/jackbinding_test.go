package mcpdirectory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ktav-lang/golang/pure"
)

func jackFixture(t *testing.T) (*Directory, string, JackBinding, map[string]map[string]string) {
	t.Helper()
	d := New()
	serverID, err := d.AddServer("signed", "https://signed.invalid/mcp")
	if err != nil {
		t.Fatal(err)
	}
	accountID, err := d.AddAccount(Account{ServerID: serverID, Name: "signed", Enabled: true, Auth: Authentication{Kind: "none"}})
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 7
	}
	public := ed25519.NewKeyFromSeed(seed)[32:]
	binding := JackBinding{ServerID: serverID, AccountName: "signed", Seed: seed, UserKID: kid(public), ServerKey: make([]byte, 32), Audience: "gateway", Port: 4555, SSHServerID: "00112233445566778899aabbccddeeff", SSHAccount: "main", Era: "legacy"}
	for i := range binding.ServerKey {
		binding.ServerKey[i] = 9
	}
	binding.ServerKID = kid(binding.ServerKey)
	return d, accountID, binding, map[string]map[string]string{binding.SSHServerID: {"main": "profile"}}
}

func TestJackBindingMetadataIsSortedOwnedAndRedacted(t *testing.T) {
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, binding, routes); err != nil {
		t.Fatal(err)
	}
	metadata := d.Metadata()
	if len(metadata.JackBindings) != 1 {
		t.Fatal("binding summary missing")
	}
	summary := metadata.JackBindings[0]
	token, err := ParseBindingToken(summary.Token)
	if err != nil || token.Revision() != summary.Revision || summary.AccountID != id || summary.ServerID != binding.ServerID || summary.SSHServerID != binding.SSHServerID || summary.UserKID != binding.UserKID || summary.ServerKID != binding.ServerKID {
		t.Fatal("binding summary did not project live binding metadata and token")
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	forbiddenValues := [][]byte{binding.Seed, binding.ServerKey, d.JackBindings[id].Generation, []byte("generation"), []byte("seed"), []byte("server_key")}
	for _, secret := range [][]byte{binding.Seed, binding.ServerKey, d.JackBindings[id].Generation} {
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			forbiddenValues = append(forbiddenValues, []byte(encoding.EncodeToString(secret)))
		}
		forbiddenValues = append(forbiddenValues, []byte(hex.EncodeToString(secret)))
	}
	for _, forbidden := range forbiddenValues {
		if bytes.Contains(encoded, forbidden) {
			t.Fatal("binding summary exposed private material")
		}
	}
	metadata.JackBindings[0].AccountID = "changed"
	if d.Metadata().JackBindings[0].AccountID != id {
		t.Fatal("metadata summary aliases directory state")
	}
}

func TestValidateBindingMetadataRejectsZeroKIDFingerprints(t *testing.T) {
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, binding, routes); err != nil {
		t.Fatal(err)
	}
	summary := d.Metadata().JackBindings[0]
	zeroKID := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, mutate := range []func(*JackBindingMetadata){
		func(value *JackBindingMetadata) { value.UserKID = zeroKID },
		func(value *JackBindingMetadata) { value.ServerKID = zeroKID },
		func(value *JackBindingMetadata) { value.UserKID = base64.RawURLEncoding.EncodeToString([]byte{1}) },
	} {
		candidate := summary
		mutate(&candidate)
		if ValidateBindingMetadata(candidate) == nil {
			t.Fatal("binding metadata accepted zero KID fingerprint")
		}
	}
}

func TestBindingTokenOpaqueEncodingStrictParse(t *testing.T) {
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, binding, routes); err != nil {
		t.Fatal(err)
	}
	token, err := d.JackBindingToken(id)
	if err != nil || token.IsZero() {
		t.Fatal("binding token unavailable")
	}
	encoded := token.Encode()
	parsed, err := ParseBindingToken(encoded)
	if err != nil || parsed != token {
		t.Fatal("binding token did not round trip")
	}
	for _, malformed := range []string{"", encoded + "=", encoded + "!", encoded + "oversized", encoded[:len(encoded)-1], base64.RawURLEncoding.EncodeToString(append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 32)...))} {
		if _, err := ParseBindingToken(malformed); err == nil {
			t.Errorf("accepted malformed token %q", malformed)
		}
	}
	if (BindingToken{}).Encode() != "" {
		t.Fatal("zero token encoded")
	}
}

func TestJackBindingRecordRoundTripAndLegacyEncoding(t *testing.T) {
	if got := New().Record(); len(got) != 3 || got["servers"] == nil || got["accounts"] == nil || got["last"] == nil {
		t.Fatal("empty record key set changed")
	}

	legacy := New()
	legacyEncoded, err := pure.EmitCanonical(legacy.Record())
	if err != nil {
		t.Fatal(err)
	}
	legacyDecoded, err := pure.LoadsStrict(string(legacyEncoded))
	if err != nil || ValidateFields(legacyDecoded) != nil {
		t.Fatal("legacy record did not remain readable")
	}
	legacyAgain, err := pure.EmitCanonical(legacy.Record())
	if err != nil || legacyEncoded != legacyAgain {
		t.Fatal("empty optional record changed canonical bytes")
	}
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, binding, routes); err != nil {
		t.Fatal(err)
	}
	encoded, err := pure.EmitCanonical(d.Record())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pure.LoadsStrict(string(encoded))
	if err != nil || ValidateFields(raw) != nil {
		t.Fatal("binding record failed strict round trip")
	}
	fields := raw.(map[string]any)["jack_bindings"].(map[string]any)[id].(map[string]any)
	for _, key := range []string{"seed", "server_key"} {
		text, ok := fields[key].(string)
		decoded, decodeErr := base64.StdEncoding.DecodeString(text)
		if !ok || decodeErr != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != text {
			clear(decoded)
			t.Fatalf("%s was not canonical standard padded base64", key)
		}
		clear(decoded)
	}
	stable, err := pure.EmitCanonical(d.Record())
	if err != nil || stable != encoded {
		t.Fatal("binding record did not re-encode stably")
	}
	decodedDirectory := New()
	if err := pure.LoadsInto(string(encoded), decodedDirectory); err != nil || decodedDirectory.Validate() != nil {
		t.Fatal("typed binding record failed to load")
	}
	decodedBinding := decodedDirectory.JackBindings[id]
	if !bytes.Equal(decodedBinding.Seed, binding.Seed) || !bytes.Equal(decodedBinding.ServerKey, binding.ServerKey) {
		t.Fatal("binding key bytes changed during wire round trip")
	}
	decodedDirectory.Clear()
	for _, field := range []string{"seed", "server_key"} {
		root := d.Record()
		wire := root["jack_bindings"].(map[string]any)[id].(map[string]any)
		value := wire[field].([]byte)
		value[0] ^= 0xff
		if bytes.Equal(value, d.JackBindings[id].Seed) || bytes.Equal(value, d.JackBindings[id].ServerKey) {
			t.Fatal("Record exposed an owned key buffer")
		}
	}
	for _, field := range []string{"seed", "server_key"} {
		for _, malformed := range []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "+" + base64.StdEncoding.EncodeToString(make([]byte, 32))[1:], strings.TrimSuffix(base64.StdEncoding.EncodeToString(make([]byte, 32)), "=") + "A"} {
			root := d.Record()
			wire := root["jack_bindings"].(map[string]any)[id].(map[string]any)
			wire[field] = malformed
			if ValidateFields(root) == nil {
				t.Fatal("noncanonical binding key accepted")
			}
		}
	}
	tooMany := make(map[string]any, MaxAccounts+1)
	for i := 0; i <= MaxAccounts; i++ {
		tooMany[fmt.Sprintf("%032x", i+1)] = map[string]any{}
	}
	oversized := d.Record()
	oversized["jack_bindings"] = tooMany
	if ValidateFields(oversized) == nil {
		t.Fatal("oversized binding collection accepted")
	}
	for _, duplicate := range []string{
		`{"servers":{},"accounts":{},"last":{},"jack_bindings":{},"jack_bindings":{}}`,
		`{"servers":{},"accounts":{},"last":{},"jack_bindings":{"00112233445566778899aabbccddeeff":{"server_id":"00112233445566778899aabbccddeeff","account_name":"x","seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","seed":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","user_kid":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","server_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","server_kid":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","audience":"a","port":1,"ssh_server_id":"00112233445566778899aabbccddeeff","ssh_account":"a","era":"legacy","revision":1,"generation":"AAAAAAAAAAAAAAAAAAAAAA=="}}}`,
	} {
		if _, err := pure.LoadsStrict(duplicate); err == nil {
			t.Fatal("strict decoder accepted duplicate extension key")
		}
	}
	root := d.Record()
	root["jack_bindings"] = map[string]any{id: map[string]any{"unexpected": true}}
	if ValidateFields(root) == nil {
		t.Fatal("unknown binding-record key accepted")
	}
}

func TestJackBindingMutationValidationAndRedaction(t *testing.T) {
	d, id, input, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, input, routes); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*JackBinding){
		func(b *JackBinding) { b.Seed = b.Seed[:31] },
		func(b *JackBinding) { b.ServerKey = b.ServerKey[:31] },
		func(b *JackBinding) { b.UserKID = "mismatch" },
		func(b *JackBinding) { b.ServerKID = "mismatch" },
		func(b *JackBinding) { b.Port = 0 },
		func(b *JackBinding) { b.Port = 65536 },
	} {
		candidate, err := d.JackBindingCopy(id)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&candidate)
		token, err := d.JackBindingToken(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.ReplaceJackBinding(id, token, candidate, routes); err != ErrInvalid {
			t.Fatal("invalid candidate refused incorrectly")
		}
		candidate.Clear()
	}
	duplicate, err := d.JackBindingCopy(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddJackBinding(id, duplicate, routes); err != ErrInvalid {
		t.Fatal("duplicate binding accepted")
	}
	duplicate.Clear()
	if d.RemoveAccount(id) != ErrChanged || d.RenameAccount(id, "renamed") != ErrChanged {
		t.Fatal("bound account mutation was not refused")
	}
	stored := d.JackBindings[id]
	for _, format := range []string{"%v", "%+v", "%#v", "%x"} {
		text := fmt.Sprintf(format, stored)
		if strings.Contains(text, string(stored.Seed)) || strings.Contains(text, string(stored.ServerKey)) || strings.Contains(text, fmt.Sprint(stored.Seed)) || strings.Contains(text, fmt.Sprint(stored.ServerKey)) || strings.Contains(text, base64.StdEncoding.EncodeToString(stored.Seed)) || strings.Contains(text, base64.StdEncoding.EncodeToString(stored.ServerKey)) {
			t.Fatal("formatted binding exposed key bytes")
		}
	}
	encoded, err := json.Marshal(stored)
	if err != nil || strings.Contains(string(encoded), fmt.Sprint(stored.Seed)) || strings.Contains(string(encoded), fmt.Sprint(stored.ServerKey)) || strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(stored.Seed)) || strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(stored.ServerKey)) {
		t.Fatal("JSON binding exposed key bytes")
	}
	seedBytes := stored.Seed
	serverKeyBytes := stored.ServerKey
	stored.Clear()
	if !bytes.Equal(seedBytes, make([]byte, len(seedBytes))) || !bytes.Equal(serverKeyBytes, make([]byte, len(serverKeyBytes))) || stored.Seed != nil || stored.ServerKey != nil {
		t.Fatal("Clear did not zero owned key buffers")
	}
	for _, candidate := range []JackBinding{
		{Seed: bytes.Repeat([]byte{0xa1}, 32), ServerKey: bytes.Repeat([]byte{0xb2}, 32)},
	} {
		message := ValidateJackBinding(candidate).Error()
		if strings.Contains(message, string(candidate.Seed)) || strings.Contains(message, string(candidate.ServerKey)) {
			t.Fatal("validation error exposed key material")
		}
	}
}

func TestJackBindingTokensRejectStaleReadd(t *testing.T) {
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	if err := d.AddJackBinding(id, binding, routes); err != nil {
		t.Fatal(err)
	}
	old, err := d.JackBindingToken(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveJackBinding(id, old); err != nil {
		t.Fatal(err)
	}
	readded := ownJackBinding(binding)
	readded.Seed[0]++
	private := ed25519.NewKeyFromSeed(readded.Seed)
	readded.UserKID = kid(private[ed25519.SeedSize:])
	clear(private)
	if err := d.AddJackBinding(id, readded, routes); err != nil {
		t.Fatal(err)
	}
	before, err := pure.EmitCanonical(d.Record())
	if err != nil {
		t.Fatal(err)
	}
	current, err := d.JackBindingToken(id)
	if err != nil || current.revision != 1 {
		t.Fatal("re-added binding token unavailable")
	}
	if d.RemoveJackBinding(id, old) != ErrChanged || d.ReplaceJackBinding(id, old, binding, routes) != ErrChanged {
		t.Fatal("stale token accepted after delete and re-add")
	}
	after, err := pure.EmitCanonical(d.Record())
	if err != nil || string(before) != after {
		t.Fatal("failed stale operation changed serialized state")
	}
	if err := d.RemoveJackBinding(id, current); err != nil {
		t.Fatal(err)
	}
	if err := d.AddJackBinding(id, readded, routes); err != nil {
		t.Fatal(err)
	}
	identicalToken, err := d.JackBindingToken(id)
	if err != nil || identicalToken == current || identicalToken.IsZero() {
		t.Fatal("identical-content re-add reused a binding generation")
	}
	if err := d.RemoveJackBinding(id, current); err != ErrChanged {
		t.Fatal("pre-recreation token removed identical-content re-add")
	}
	if err := d.RemoveJackBinding(id, identicalToken); err != nil {
		t.Fatal("current identical-content re-add token was rejected")
	}
	replaceBase := ownJackBinding(readded)
	if err := d.AddJackBinding(id, replaceBase, routes); err != nil {
		t.Fatal(err)
	}
	preReplace, err := d.JackBindingToken(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceJackBinding(id, preReplace, replaceBase, routes); err != nil {
		t.Fatal(err)
	}
	postReplace, err := d.JackBindingToken(id)
	if err != nil || postReplace == preReplace || d.RemoveJackBinding(id, preReplace) != ErrChanged {
		t.Fatal("replace did not advance binding generation")
	}
}

func TestJackBindingChangesInvalidateRememberedSelection(t *testing.T) {
	d, id, binding, routes := jackFixture(t)
	defer d.Clear()
	token := func() BindingToken {
		value, err := d.JackBindingToken(id)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	for _, step := range []struct {
		name   string
		change func() error
	}{
		{"add", func() error { return d.AddJackBinding(id, binding, routes) }},
		{"replace", func() error { return d.ReplaceJackBinding(id, token(), binding, routes) }},
		{"remove", func() error { return d.RemoveJackBinding(id, token()) }},
	} {
		before, err := d.CurrentBinding(id)
		if err != nil || d.Remember("deploy", []Binding{before}) != nil {
			t.Fatal(step.name, "selection setup failed")
		}
		if err := step.change(); err != nil {
			t.Fatal(step.name, err)
		}
		after, err := d.CurrentBinding(id)
		if err != nil || after.AccountRevision != before.AccountRevision+1 || len(d.Suggested("deploy")) != 0 {
			t.Fatal(step.name, "kept the previous selection confirmed")
		}
	}
}

func TestDirectBindingIsStoredWithoutSSH(t *testing.T) {
	d, id, binding, servers := jackFixture(t)
	before := bindingToken(id, binding)
	binding.URL, binding.Port, binding.SSHServerID, binding.SSHAccount = "https://pc.example/mcp", 0, "", ""
	if bindingToken(id, binding) == before {
		t.Error("the route does not change the token")
	}
	for name, change := range map[string]func(*JackBinding){
		"both routes":  func(b *JackBinding) { b.Port = 1 },
		"SSH account":  func(b *JackBinding) { b.SSHAccount = "main" },
		"plain http":   func(b *JackBinding) { b.URL = "http://pc.example/mcp" },
		"weak http":    func(b *JackBinding) { b.URL, b.Encryption = "http://192.0.2.1:3000/mcp", "off" },
		"other scheme": func(b *JackBinding) { b.URL, b.Encryption = "ftp://pc.example/mcp", "required" },
		"no route":     func(b *JackBinding) { b.URL = "" },
		"mode":         func(b *JackBinding) { b.Encryption = "optional" }, // stored as nothing
	} {
		bad := ownJackBinding(binding)
		change(&bad)
		if err := d.AddJackBinding(id, bad, servers); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	if err := d.AddJackBinding(id, binding, map[string]map[string]string{}); err != nil {
		t.Fatal(err)
	}
	summary := d.Metadata().JackBindings[0]
	if summary.URL != binding.URL || ValidateBindingMetadata(summary) != nil || !d.JackBindings[id].ValidFor(id, d.Accounts, map[string]map[string]string{}) {
		t.Fatalf("metadata: %+v", summary)
	}

	// The record goes through the same generic decoding as in the database.
	encoded, err := json.Marshal(d.Record())
	if err != nil {
		t.Fatal(err)
	}
	decode := func(change func(map[string]any)) error {
		var raw map[string]any
		if err := json.Unmarshal(encoded, &raw); err != nil {
			t.Fatal(err)
		}
		stored := raw["jack_bindings"].(map[string]any)[id].(map[string]any)
		for _, key := range []string{"port", "revision"} {
			stored[key] = uint64(stored[key].(float64))
		}
		change(stored)
		return ValidateFields(raw)
	}
	if err := decode(func(map[string]any) {}); err != nil {
		t.Fatalf("a stored direct binding is refused: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"empty url":   func(b map[string]any) { b["url"] = "" },
		"url type":    func(b map[string]any) { b["url"] = 1 },
		"missing url": func(b map[string]any) { delete(b, "url") },
		"with port":   func(b map[string]any) { b["port"] = uint64(5) },
	} {
		if decode(change) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	copied := d.CloneOwned()
	if !reflect.DeepEqual(copied.JackBindings[id].URL, binding.URL) {
		t.Error("a copy lost the address")
	}
	if bytes.Contains(encoded, []byte("encryption")) {
		t.Error("the default mode changed the stored form")
	}

	previous, err := d.JackBindingToken(id)
	if err != nil {
		t.Fatal(err)
	}
	binding.Encryption = "required"
	if err := d.ReplaceJackBinding(id, previous, binding, map[string]map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if encoded, err = json.Marshal(d.Record()); err != nil {
		t.Fatal(err)
	}
	if err := decode(func(map[string]any) {}); err != nil || !bytes.Contains(encoded, []byte(`"encryption":"required"`)) {
		t.Fatalf("a stored mode is refused or lost: %v", err)
	}
	for name, value := range map[string]any{"empty": "", "optional": "optional", "unknown": "on", "type": true} {
		if decode(func(b map[string]any) { b["encryption"] = value }) == nil {
			t.Errorf("encryption %s was accepted", name)
		}
	}
	// http to another computer is stored with this mode only.
	for name, address := range map[string]string{"name": "http://pc.example/mcp", "address": "http://192.0.2.1:3000/mcp"} {
		if err := decode(func(b map[string]any) { b["url"] = address }); err != nil {
			t.Errorf("encrypted http to a %s is refused: %v", name, err)
		}
		if decode(func(b map[string]any) { b["url"] = address; delete(b, "encryption") }) == nil {
			t.Errorf("open http to a %s was accepted", name)
		}
	}
	weaker := d.JackBindings[id]
	covered := bindingToken(id, weaker)
	weaker.Encryption = ""
	if bindingToken(id, weaker) == covered {
		t.Error("the token does not cover the mode")
	}
	if summary := d.Metadata().JackBindings[0]; summary.Encryption != "required" || ValidateBindingMetadata(summary) != nil || d.CloneOwned().JackBindings[id].Encryption != "required" {
		t.Errorf("metadata: %+v", summary)
	}
}

func TestJackSignerSignsWithoutShowingTheKey(t *testing.T) {
	_, _, binding, _ := jackFixture(t)
	seed := bytes.Clone(binding.Seed)
	signer, err := NewJackSigner(binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(binding.Seed, seed) {
		t.Error("the caller's seed was changed")
	}
	signature, err := signer.Sign([]byte("message"))
	if err != nil || !ed25519.Verify(signer.PublicKey(), []byte("message"), signature) || signer.KID() != binding.UserKID || UserKeyID(seed) != signer.KID() {
		t.Fatalf("signature is wrong: %v", err)
	}
	shown := signer.Binding()
	if len(shown.Seed) != 0 || shown.Audience != binding.Audience || !bytes.Equal(shown.ServerKey, binding.ServerKey) {
		t.Errorf("binding: seed of %d bytes", len(shown.Seed))
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, signer); text != "<private MCP-JACK signer>" {
			t.Errorf("%s shows %q", format, text)
		}
	}
	signer.Close()
	if _, err := signer.Sign([]byte("message")); err == nil {
		t.Error("a closed signer signs")
	}
	binding.UserKID = binding.ServerKID
	if _, err := NewJackSigner(binding); err == nil {
		t.Error("a foreign key id was accepted")
	}
	if UserKeyID(seed[1:]) != "" {
		t.Error("a short seed has a key id")
	}
}
