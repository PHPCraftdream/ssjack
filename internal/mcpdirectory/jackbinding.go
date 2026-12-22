package mcpdirectory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf8"
)

// JackBinding is keeper-private configuration for one SSH-routed signed binding.
type JackBinding struct {
	ServerID    string `json:"server_id"`
	AccountName string `json:"account_name"`
	Seed        []byte `json:"seed"`
	UserKID     string `json:"user_kid"`
	ServerKey   []byte `json:"server_key"`
	ServerKID   string `json:"server_kid"`
	Audience    string `json:"audience"`
	Port        int    `json:"port"`
	SSHServerID string `json:"ssh_server_id"`
	SSHAccount  string `json:"ssh_account"`
	Era         string `json:"era"`
	Revision    uint64 `json:"revision"`
	Generation  []byte `json:"generation"`
}

func kid(key []byte) string {
	sum := sha256.Sum256(key)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func userKID(seed []byte) string {
	private := ed25519.NewKeyFromSeed(seed)
	public := append([]byte(nil), private[ed25519.SeedSize:]...)
	clear(private)
	return kid(public)
}

func (b JackBinding) ValidFor(accountID string, accounts map[string]Account, sshServers map[string]map[string]string) bool {
	if !b.validFor(accountID, accounts) || sshServers == nil {
		return false
	}
	sshAccounts, ok := sshServers[b.SSHServerID]
	if !ok {
		return false
	}
	_, exists := sshAccounts[b.SSHAccount]
	return exists
}

func (b JackBinding) validFor(accountID string, accounts map[string]Account) bool {
	if !validID(accountID) || !validID(b.ServerID) || b.Revision == 0 || len(b.Generation) != 16 || len(b.Seed) != ed25519.SeedSize || b.UserKID != userKID(b.Seed) || len(b.ServerKey) != ed25519.PublicKeySize || b.ServerKID != kid(b.ServerKey) || b.Port < 1 || b.Port > 65535 || b.Era != "legacy" || !validText(b.Audience, 1, 256) || !validID(b.SSHServerID) || !namePattern.MatchString(b.SSHAccount) {
		return false
	}
	account, ok := accounts[accountID]
	return ok && account.ServerID == b.ServerID && account.Name == b.AccountName && namePattern.MatchString(b.AccountName)
}

func validText(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func ownJackBinding(binding JackBinding) JackBinding {
	binding.Seed = append([]byte(nil), binding.Seed...)
	binding.ServerKey = append([]byte(nil), binding.ServerKey...)
	binding.Generation = append([]byte(nil), binding.Generation...)
	return binding
}

func (b *JackBinding) Clear() {
	if b == nil {
		return
	}
	clear(b.Seed)
	b.Seed = nil
	clear(b.ServerKey)
	b.ServerKey = nil
	clear(b.Generation)
	b.Generation = nil
}

// CloneOwned returns an independent directory copy with owned secret buffers.
func (d *Directory) CloneOwned() *Directory {
	if d == nil {
		return nil
	}
	clone := New()
	if d.JackBindings != nil {
		clone.JackBindings = make(map[string]JackBinding, len(d.JackBindings))
	}
	for id, server := range d.Servers {
		clone.Servers[id] = server
	}
	for id, account := range d.Accounts {
		clone.Accounts[id] = ownAccount(account)
	}
	for context, selected := range d.Last {
		clone.Last[context] = append([]Binding{}, selected...)
	}
	for id, binding := range d.JackBindings {
		clone.JackBindings[id] = ownJackBinding(binding)
	}
	return clone
}

func (b JackBinding) String() string   { return "<private MCP-JACK binding>" }
func (b JackBinding) GoString() string { return b.String() }

func (b JackBinding) MarshalJSON() ([]byte, error) {
	return []byte(`"<private MCP-JACK binding>"`), nil
}

// JackBindingCopy returns an independent binding copy with owned key buffers.
func (d *Directory) JackBindingCopy(accountID string) (JackBinding, error) {
	if d == nil {
		return JackBinding{}, ErrMissing
	}
	binding, ok := d.JackBindings[accountID]
	if !ok {
		return JackBinding{}, ErrMissing
	}
	return ownJackBinding(binding), nil
}

type BindingToken struct {
	revision    uint64
	fingerprint [sha256.Size]byte
}

func (t BindingToken) Revision() uint64 { return t.revision }

func (t BindingToken) IsZero() bool { return t.revision == 0 }

// ValidateBindingMetadata checks the redacted wire summary without requiring private key material.
func ValidateBindingMetadata(summary JackBindingMetadata) error {
	if !validID(summary.AccountID) || !validID(summary.ServerID) || !validID(summary.SSHServerID) ||
		!namePattern.MatchString(summary.SSHAccount) || !validText(summary.Audience, 1, 256) ||
		summary.Port < 1 || summary.Port > 65535 || summary.Era != "legacy" ||
		!validKID(summary.UserKID) || !validKID(summary.ServerKID) || summary.Revision == 0 {
		return ErrInvalid
	}
	token, err := ParseBindingToken(summary.Token)
	if err != nil || token.Revision() != summary.Revision {
		return ErrInvalid
	}
	return nil
}

func validKID(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return false
	}
	for _, b := range decoded {
		if b != 0 {
			return true
		}
	}
	return false
}

// Encode returns the canonical opaque representation of a binding token.
func (t BindingToken) Encode() string {
	if t.IsZero() {
		return ""
	}
	var raw [8 + sha256.Size]byte
	binary.BigEndian.PutUint64(raw[:8], t.revision)
	copy(raw[8:], t.fingerprint[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// ParseBindingToken strictly parses the canonical opaque representation returned by Encode.
func ParseBindingToken(encoded string) (BindingToken, error) {
	var token BindingToken
	if len(encoded) != base64.RawURLEncoding.EncodedLen(8+sha256.Size) {
		return token, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 8+sha256.Size || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return token, ErrInvalid
	}
	token.revision = binary.BigEndian.Uint64(raw[:8])
	if token.revision == 0 {
		return BindingToken{}, ErrInvalid
	}
	copy(token.fingerprint[:], raw[8:])
	if token.fingerprint == [sha256.Size]byte{} {
		return BindingToken{}, ErrInvalid
	}
	return token, nil
}

func bindingToken(accountID string, binding JackBinding) BindingToken {
	h := sha256.New()
	h.Write(binding.Generation)
	values := []string{accountID, binding.ServerID, binding.AccountName, binding.UserKID, binding.ServerKID, binding.Audience, binding.SSHServerID, binding.SSHAccount, binding.Era}
	h.Write(binding.Generation)
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		h.Write(size[:])
		h.Write([]byte(value))
	}
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], uint64(binding.Port))
	h.Write(number[:])
	binary.BigEndian.PutUint64(number[:], binding.Revision)
	h.Write(number[:])
	var token BindingToken
	token.revision = binding.Revision
	copy(token.fingerprint[:], h.Sum(nil))
	return token
}

func (d *Directory) JackBindingToken(accountID string) (BindingToken, error) {
	if d == nil {
		return BindingToken{}, ErrMissing
	}
	binding, ok := d.JackBindings[accountID]
	if !ok {
		return BindingToken{}, ErrMissing
	}
	return bindingToken(accountID, binding), nil
}

func (d *Directory) AddJackBinding(accountID string, binding JackBinding, sshServers map[string]map[string]string) error {
	if d == nil || d.Validate() != nil || len(d.JackBindings) >= MaxAccounts {
		return ErrInvalid
	}
	if _, exists := d.JackBindings[accountID]; exists {
		return ErrInvalid
	}
	binding.Revision = 1
	if err := newBindingGeneration(&binding); err != nil {
		return err
	}
	defer clear(binding.Generation)
	return d.setJackBinding(accountID, binding, sshServers, nil)
}

func (d *Directory) ReplaceJackBinding(accountID string, expected BindingToken, binding JackBinding, sshServers map[string]map[string]string) error {
	if d == nil || d.Validate() != nil {
		return ErrInvalid
	}
	previous, exists := d.JackBindings[accountID]
	if !exists {
		return ErrMissing
	}
	if expected.revision == 0 || bindingToken(accountID, previous) != expected || expected.revision == math.MaxUint64 {
		return ErrChanged
	}
	binding.Revision = expected.revision + 1
	if err := newBindingGeneration(&binding); err != nil {
		return err
	}
	defer clear(binding.Generation)
	return d.setJackBinding(accountID, binding, sshServers, &previous)
}

func newBindingGeneration(binding *JackBinding) error {
	generation := make([]byte, 16)
	if _, err := rand.Read(generation); err != nil {
		clear(generation)
		return errors.New("could not generate binding identity")
	}
	binding.Generation = generation
	return nil
}

func (d *Directory) setJackBinding(accountID string, binding JackBinding, sshServers map[string]map[string]string, previous *JackBinding) error {
	if !validID(accountID) || !binding.validFor(accountID, d.Accounts) {
		return ErrInvalid
	}
	if sshServers == nil {
		return ErrInvalid
	}
	accounts, ok := sshServers[binding.SSHServerID]
	if !ok {
		return ErrInvalid
	}
	if _, ok := accounts[binding.SSHAccount]; !ok {
		return ErrInvalid
	}
	if err := d.advanceAccountRevision(accountID); err != nil {
		return err
	}
	owned := ownJackBinding(binding)
	if previous != nil {
		previous.Clear()
	}
	if d.JackBindings == nil {
		d.JackBindings = make(map[string]JackBinding)
	}
	d.JackBindings[accountID] = owned
	return nil
}

func (d *Directory) RemoveJackBinding(accountID string, expected BindingToken) error {
	if d == nil || d.Validate() != nil {
		return ErrInvalid
	}
	previous, exists := d.JackBindings[accountID]
	if !exists {
		return ErrMissing
	}
	if expected.revision == 0 || bindingToken(accountID, previous) != expected {
		return ErrChanged
	}
	if err := d.advanceAccountRevision(accountID); err != nil {
		return err
	}
	previous.Clear()
	delete(d.JackBindings, accountID)
	return nil
}

// advanceAccountRevision drops remembered selections: the route or identity changes.
func (d *Directory) advanceAccountRevision(accountID string) error {
	account, ok := d.Accounts[accountID]
	if !ok {
		return ErrMissing
	}
	if account.Revision == math.MaxUint64 {
		return ErrInvalid
	}
	account.Revision++
	d.Accounts[accountID] = account
	return nil
}

func ValidateJackBinding(binding JackBinding) error {
	if len(binding.Seed) != ed25519.SeedSize || len(binding.ServerKey) != ed25519.PublicKeySize || binding.UserKID != userKID(binding.Seed) || binding.ServerKID != kid(binding.ServerKey) || !validText(binding.Audience, 1, 256) || binding.Port < 1 || binding.Port > 65535 || binding.Era != "legacy" {
		return ErrInvalid
	}
	return nil
}
