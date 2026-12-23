package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sort"
	"unicode/utf8"

	"github.com/PHPCraftdream/ssjack/internal/appstoreplaceholder"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/sshproxy"
	"github.com/PHPCraftdream/ssjack/internal/vault/internal/approval"
	"github.com/PHPCraftdream/ssjack/internal/vault/internal/record"
)

func directoryID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	if id == ([16]byte{}) {
		return "", errors.New("invalid generated directory identity")
	}
	return hex.EncodeToString(id[:]), nil
}

func ValidDirectoryID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == id && !bytes.Equal(decoded, make([]byte, 16))
}

func (v *Vault) validateDirectory() error {
	if v.Servers == nil || v.Secrets == nil || len(v.Servers) > 64 || len(v.Secrets) > 128 {
		return errors.New("invalid vault directory bounds")
	}
	names, credentials := make(map[string]bool), make(map[string]bool)
	for id, server := range v.Servers {
		if !ValidDirectoryID(id) || record.ValidateName(server.Name) != nil || names[server.Name] || len(server.Accounts) == 0 || len(server.Accounts) > 64 {
			return errors.New("invalid or duplicate server")
		}
		names[server.Name] = true
		var first *Target
		for name, profile := range server.Accounts {
			target, exists := v.Targets[profile]
			if record.ValidateName(name) != nil || !exists || credentials[profile] {
				return errors.New("invalid or multiply assigned server account")
			}
			credentials[profile] = true
			if first != nil && (first.Address != target.Address || !sameHostKeys(first.HostKeys, target.HostKeys) || !sshproxy.Equal(first.Proxy, target.Proxy)) {
				return errors.New("server accounts must share address, verified host keys and proxy settings")
			}
			copy := target
			first = &copy
		}
	}
	if len(credentials) != len(v.Targets) {
		return errors.New("unassigned credential record")
	}
	scopedNames := make(map[string]bool)
	for id, secret := range v.Secrets {
		if !ValidDirectoryID(id) || record.ValidateName(secret.Name) != nil {
			return errors.New("invalid named secret")
		}
		if secret.ServerID != "" {
			if _, exists := v.Servers[secret.ServerID]; !exists {
				return errors.New("secret refers to an unknown server")
			}
		}
		key := secret.ServerID + "/" + secret.Name
		if scopedNames[key] {
			return errors.New("duplicate secret name in scope")
		}
		scopedNames[key] = true
		value, stored := v.SecretValues[id]
		if stored == (secret.Ref != "") {
			return errors.New("a named secret needs either a value or a store reference")
		}
		if stored {
			if err := ValidateSecretValue(value); err != nil {
				return err
			}
			continue
		}
		reference, err := appstoreplaceholder.Parse([]byte(secret.Ref))
		if err != nil {
			return errors.New("invalid named secret reference")
		}
		canonical, err := appstoreplaceholder.Encode(reference)
		if err != nil || string(canonical) != secret.Ref {
			return errors.New("named secret reference must be canonical")
		}
	}
	for id := range v.SecretValues {
		if _, exists := v.Secrets[id]; !exists {
			return errors.New("secret value without a name")
		}
	}
	return nil
}

func sameHostKeys(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// NewDirectory creates an empty current-schema database.
func NewDirectory() *Vault {
	return &Vault{Version: 2, Targets: make(map[string]Target), Servers: make(map[string]Server), Secrets: make(map[string]SecretBinding)}
}

// InitializeDirectory installs the first account in an empty database.
func (v *Vault) InitializeDirectory(name string, target Target) error {
	if err := v.validate(); err != nil {
		return err
	}
	if len(v.Targets) != 0 || len(v.Servers) != 0 || len(v.Secrets) != 0 || v.OwnerStore != nil || v.RemoteMCP != nil || v.Approvals != nil {
		return errors.New("directory initialization requires an empty database")
	}
	id, err := directoryID()
	if err != nil {
		return err
	}
	candidate := NewDirectory()
	candidate.Targets[name] = record.OwnTarget(target)
	candidate.Servers[id] = Server{Name: name, Accounts: map[string]string{"main": name}}
	if err := candidate.validate(); err != nil {
		candidate.Close()
		return err
	}
	v.Version, v.Targets, v.Servers, v.Secrets = candidate.Version, candidate.Targets, candidate.Servers, candidate.Secrets
	return nil
}

func (v *Vault) ServerID(name string) (string, error) {
	if err := v.validate(); err != nil {
		return "", err
	}
	for id, server := range v.Servers {
		if server.Name == name {
			return id, nil
		}
	}
	return "", errors.New("server does not exist")
}

// AccountProfile returns a credential name, never credential bytes.
func (v *Vault) AccountProfile(serverID, account string) (string, error) {
	if err := v.validate(); err != nil {
		return "", err
	}
	server, exists := v.Servers[serverID]
	if !exists {
		return "", errors.New("server does not exist")
	}
	profile, exists := server.Accounts[account]
	if !exists {
		return "", errors.New("server account does not exist")
	}
	return profile, nil
}

// NamedReference uses an explicit scope; local names never shadow global names.
func (v *Vault) NamedReference(serverID, name string) (string, error) {
	if err := v.validate(); err != nil {
		return "", err
	}
	if serverID != "" {
		if _, exists := v.Servers[serverID]; !exists {
			return "", errors.New("server does not exist")
		}
	}
	for _, secret := range v.Secrets {
		if secret.ServerID == serverID && secret.Name == name {
			return secret.Ref, nil
		}
	}
	return "", errors.New("named secret does not exist in selected scope")
}

func (v *Vault) directoryCopy() (*Vault, error) {
	if err := v.validate(); err != nil {
		return nil, err
	}
	if v.Version != 2 {
		return nil, errors.New("directory payload schema v2 is required")
	}
	copy := &Vault{Version: 2, Targets: make(map[string]Target), Servers: make(map[string]Server), Secrets: make(map[string]SecretBinding), OwnerStore: v.OwnerStore, RemoteMCP: v.RemoteMCP}
	for name, target := range v.Targets {
		copy.Targets[name] = target
	}
	for id, server := range v.Servers {
		accounts := make(map[string]string)
		for name, profile := range server.Accounts {
			accounts[name] = profile
		}
		copy.Servers[id] = Server{Name: server.Name, Accounts: accounts}
	}
	for id, secret := range v.Secrets {
		copy.Secrets[id] = secret
	}
	copy.SecretValues = make(map[string][]byte, len(v.SecretValues))
	for id, value := range v.SecretValues {
		copy.SecretValues[id] = value
	}
	if len(v.Approvals) != 0 {
		copy.Approvals = make(map[string]approval.Record, len(v.Approvals))
		for name, record := range v.Approvals {
			copy.Approvals[name] = record
		}
	}
	return copy, nil
}

func (v *Vault) applyDirectory(copy *Vault) error {
	if err := copy.validate(); err != nil {
		return err
	}
	previousRemote := v.RemoteMCP
	v.Targets, v.Servers, v.Secrets, v.SecretValues = copy.Targets, copy.Servers, copy.Secrets, copy.SecretValues
	v.Approvals = copy.Approvals
	if copy.RemoteMCP != previousRemote {
		v.RemoteMCP = copy.RemoteMCP
		if previousRemote != nil {
			previousRemote.Clear()
		}
	}
	return nil
}

// AddProfile adds one server with a single account "main" whose credential
// profile has the server name, as InitializeDirectory does.
func (v *Vault) AddProfile(name string, target Target) error {
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	if _, exists := copy.Targets[name]; exists {
		return errors.New("profile already exists")
	}
	id, err := directoryID()
	if err != nil {
		return err
	}
	owned := record.OwnTarget(target)
	copy.Targets[name] = owned
	copy.Servers[id] = Server{Name: name, Accounts: map[string]string{"main": name}}
	if err := v.applyDirectory(copy); err != nil {
		clear(owned.PrivateKey)
		clear(owned.Password)
		owned.Proxy.Clear()
		return err
	}
	return nil
}

func (v *Vault) AddServer(name, account string, target Target) (string, error) {
	copy, err := v.directoryCopy()
	if err != nil {
		return "", err
	}
	id, err := directoryID()
	if err != nil {
		return "", err
	}
	profile, err := directoryID()
	if err != nil {
		return "", err
	}
	if _, exists := copy.Servers[id]; exists {
		return "", errors.New("server identity collision")
	}
	if _, exists := copy.Targets[profile]; exists {
		return "", errors.New("account identity collision")
	}
	owned := record.OwnTarget(target)
	copy.Targets[profile] = owned
	copy.Servers[id] = Server{Name: name, Accounts: map[string]string{account: profile}}
	if err := v.applyDirectory(copy); err != nil {
		clear(owned.PrivateKey)
		clear(owned.Password)
		owned.Proxy.Clear()
		return "", err
	}
	return id, nil
}

func (v *Vault) SetAccount(serverID, name string, target Target) error {
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	server, exists := copy.Servers[serverID]
	if !exists {
		return errors.New("server does not exist")
	}
	for _, selected := range server.Accounts {
		route := copy.Targets[selected].Proxy
		if target.Proxy != nil && !sshproxy.Equal(target.Proxy, route) {
			return errors.New("proxy settings belong to the server, not an SSH account")
		}
		target.Proxy = route
		break
	}
	profile, exists := server.Accounts[name]
	var previous Target
	if exists {
		previous = copy.Targets[profile]
	} else {
		profile, err = directoryID()
		if err != nil {
			return err
		}
		if _, collision := copy.Targets[profile]; collision {
			return errors.New("account identity collision")
		}
	}
	owned := record.OwnTarget(target)
	copy.Targets[profile], server.Accounts[name] = owned, profile
	if err := v.applyDirectory(copy); err != nil {
		clear(owned.PrivateKey)
		clear(owned.Password)
		owned.Proxy.Clear()
		return err
	}
	clear(previous.PrivateKey)
	clear(previous.Password)
	previous.Proxy.Clear()
	return nil
}

func (v *Vault) RenameServer(id, name string) error {
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	server, exists := copy.Servers[id]
	if !exists {
		return errors.New("server does not exist")
	}
	server.Name = name
	copy.Servers[id] = server
	return v.applyDirectory(copy)
}

func (v *Vault) RemoveSecretBinding(id string) error {
	if v.OwnerStore != nil && v.OwnerStore.Pending != nil {
		return errors.New("resolve the pending owner intent before removing secret bindings")
	}
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	if _, exists := copy.Secrets[id]; !exists {
		return errors.New("named secret does not exist")
	}
	delete(copy.Secrets, id)
	delete(copy.SecretValues, id)
	return v.applyDirectory(copy)
}

// Limits of a stored secret. The output mask replaces every occurrence of a
// value, so a very short one would destroy unrelated output.
const (
	MinSecretValue = 4
	MaxSecretValue = 16384
)

func ValidateSecretValue(value []byte) error {
	switch {
	case len(value) < MinSecretValue || len(value) > MaxSecretValue:
		return errors.New("a secret value must have 4 to 16384 bytes")
	case !utf8.Valid(value) || bytes.IndexByte(value, 0) >= 0:
		return errors.New("a secret value must be text without NUL")
	}
	return nil
}

// SetSecret stores a value in the database: under a new name when id is empty,
// or for an existing secret, whose store reference it then replaces.
func (v *Vault) SetSecret(id, name, serverID string, value []byte) (string, error) {
	copy, err := v.directoryCopy()
	if err != nil {
		return "", err
	}
	if id == "" {
		if id, err = directoryID(); err != nil {
			return "", err
		}
		if _, collision := copy.Secrets[id]; collision {
			return "", errors.New("secret identity collision")
		}
	} else if _, exists := copy.Secrets[id]; !exists {
		return "", errors.New("named secret does not exist")
	}
	owned := bytes.Clone(value)
	copy.Secrets[id], copy.SecretValues[id] = SecretBinding{Name: name, ServerID: serverID}, owned
	if err := v.applyDirectory(copy); err != nil {
		clear(owned)
		return "", err
	}
	return id, nil
}

// UsableSecrets returns copies of the global values and of those of one server,
// by name. A server's own secret wins over a global one with the same name.
func (v *Vault) UsableSecrets(serverID string) map[string][]byte {
	result := make(map[string][]byte)
	for _, scope := range []string{"", serverID} {
		for id, value := range v.SecretValues {
			if secret := v.Secrets[id]; secret.ServerID == scope {
				result[secret.Name] = bytes.Clone(value)
			}
		}
	}
	return result
}

// BindSecret updates exact metadata only; value writes use the app-store lifecycle.
func (v *Vault) BindSecret(id string, secret SecretBinding) (string, error) {
	if v.OwnerStore != nil && v.OwnerStore.Pending != nil {
		return "", errors.New("resolve the pending owner intent before changing secret bindings")
	}
	copy, err := v.directoryCopy()
	if err != nil {
		return "", err
	}
	if id == "" {
		id, err = directoryID()
		if err != nil {
			return "", err
		}
		if _, collision := copy.Secrets[id]; collision {
			return "", errors.New("secret identity collision")
		}
	} else if _, exists := copy.Secrets[id]; !exists {
		return "", errors.New("named secret does not exist")
	}
	copy.Secrets[id] = secret
	if err := v.applyDirectory(copy); err != nil {
		return "", err
	}
	return id, nil
}

// SetServerProxy atomically updates every account. Nil explicitly selects direct.
func (v *Vault) SetServerProxy(serverID string, route *sshproxy.Config) error {
	if route != nil && (route.Type == "" || route.Validate() != nil) {
		return sshproxy.ErrConfig
	}
	candidate, err := v.directoryCopy()
	if err != nil {
		return err
	}
	server, exists := candidate.Servers[serverID]
	if !exists {
		return errors.New("server does not exist")
	}
	var previous, owned []*sshproxy.Config
	for _, profile := range server.Accounts {
		target := candidate.Targets[profile]
		previous = append(previous, target.Proxy)
		target.Proxy = sshproxy.Clone(route)
		owned = append(owned, target.Proxy)
		candidate.Targets[profile] = target
	}
	if err := v.applyDirectory(candidate); err != nil {
		for _, route := range owned {
			route.Clear()
		}
		return err
	}
	for _, route := range previous {
		route.Clear()
	}
	return nil
}

// HasMCPContext reports whether remote MCP choices can belong to this name: an
// existing SSH profile, or the session without one.
func (v *Vault) HasMCPContext(name string) bool {
	_, exists := v.Targets[name]
	return exists || name == mcpdirectory.NoSSH
}

func (v *Vault) validateRemoteMCP() error {
	if err := v.RemoteMCP.Validate(); err != nil {
		return err
	}
	if v.RemoteMCP != nil {
		sshServers := make(map[string]map[string]string, len(v.Servers))
		for id, server := range v.Servers {
			sshServers[id] = server.Accounts
		}
		for id, binding := range v.RemoteMCP.JackBindings {
			if !binding.ValidFor(id, v.RemoteMCP.Accounts, sshServers) {
				return mcpdirectory.ErrInvalid
			}
		}
		for profile := range v.RemoteMCP.Last {
			if !v.HasMCPContext(profile) {
				return mcpdirectory.ErrInvalid
			}
		}
	}
	return nil
}

func (v *Vault) AddRemoteMCPJackBinding(accountID string, binding mcpdirectory.JackBinding) error {
	if v == nil || v.RemoteMCP == nil {
		return mcpdirectory.ErrInvalid
	}
	candidate, err := v.directoryCopy()
	if err != nil {
		return mcpdirectory.ErrInvalid
	}
	candidate.RemoteMCP = v.RemoteMCP.CloneOwned()
	if candidate.Version != 2 || candidate.RemoteMCP == nil {
		if candidate.RemoteMCP != nil {
			candidate.RemoteMCP.Clear()
		}
		return mcpdirectory.ErrInvalid
	}
	sshServers := make(map[string]map[string]string, len(candidate.Servers))
	for id, server := range candidate.Servers {
		sshServers[id] = server.Accounts
	}
	if err := candidate.RemoteMCP.AddJackBinding(accountID, binding, sshServers); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	if err := v.applyDirectory(candidate); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	return nil
}

func (v *Vault) ReplaceRemoteMCPJackBinding(accountID string, expected mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	if v == nil || v.RemoteMCP == nil {
		return mcpdirectory.ErrInvalid
	}
	candidate, err := v.directoryCopy()
	if err != nil {
		return mcpdirectory.ErrInvalid
	}
	candidate.RemoteMCP = v.RemoteMCP.CloneOwned()
	if candidate.RemoteMCP == nil {
		return mcpdirectory.ErrMissing
	}
	sshServers := make(map[string]map[string]string, len(candidate.Servers))
	for id, server := range candidate.Servers {
		sshServers[id] = server.Accounts
	}
	if err := candidate.RemoteMCP.ReplaceJackBinding(accountID, expected, binding, sshServers); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	if err := v.applyDirectory(candidate); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	return nil
}

func (v *Vault) RemoveRemoteMCPJackBinding(accountID string, expected mcpdirectory.BindingToken) error {
	if v == nil || v.RemoteMCP == nil {
		return mcpdirectory.ErrInvalid
	}
	candidate, err := v.directoryCopy()
	if err != nil {
		return mcpdirectory.ErrInvalid
	}
	candidate.RemoteMCP = v.RemoteMCP.CloneOwned()
	if candidate.RemoteMCP == nil {
		return mcpdirectory.ErrMissing
	}
	if err := candidate.RemoteMCP.RemoveJackBinding(accountID, expected); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	if err := v.applyDirectory(candidate); err != nil {
		candidate.RemoteMCP.Clear()
		return err
	}
	return nil
}

// RemoteMCPJackBindingToken returns non-secret identity for conditional mutations.
func (v *Vault) RemoteMCPJackBindingToken(accountID string) (mcpdirectory.BindingToken, error) {
	if v == nil || v.RemoteMCP == nil || v.validate() != nil {
		return mcpdirectory.BindingToken{}, mcpdirectory.ErrMissing
	}
	return v.RemoteMCP.JackBindingToken(accountID)
}

// RemoteMCPJackBindingCopy returns an independent owned copy for keeper-scoped use.
func (v *Vault) RemoteMCPJackBindingCopy(accountID string) (mcpdirectory.JackBinding, error) {
	if v == nil || v.RemoteMCP == nil || v.validate() != nil {
		return mcpdirectory.JackBinding{}, mcpdirectory.ErrMissing
	}
	return v.RemoteMCP.JackBindingCopy(accountID)
}

// RememberRemoteMCP stores a preference, never a grant to access credentials.
func (v *Vault) RememberRemoteMCP(serverID, account string, selected []mcpdirectory.Binding) error {
	profile, err := v.AccountProfile(serverID, account)
	if err != nil {
		return err
	}
	if v.RemoteMCP == nil {
		if len(selected) != 0 {
			return mcpdirectory.ErrMissing
		}
		return nil
	}
	return v.RemoteMCP.Remember(profile, selected)
}
func (v *Vault) SuggestedRemoteMCP(serverID, account string) ([]mcpdirectory.Binding, error) {
	profile, err := v.AccountProfile(serverID, account)
	if err != nil {
		return nil, err
	}
	return v.RemoteMCP.Suggested(profile), nil
}

// ListApplicationApprovals returns approval records sorted by name; the
// internal map itself is never exposed mutably.
func (v *Vault) ListApplicationApprovals() ([]approval.Record, error) {
	if err := v.validate(); err != nil {
		return nil, err
	}
	records := make([]approval.Record, 0, len(v.Approvals))
	for _, name := range approval.SortedNames(v.Approvals) {
		records = append(records, v.Approvals[name])
	}
	return records, nil
}

// ApproveApplication stores or explicitly replaces one approval record using
// the directory copy/apply pattern so the payload-hash discipline holds.
// replacesHash == "" adds a new record and refuses an existing name;
// otherwise it must equal the stored descriptor hash the owner last
// reviewed, so a stale or unreviewed replacement is refused.
func (v *Vault) ApproveApplication(rec approval.Record, replacesHash string) error {
	if err := v.validate(); err != nil {
		return err
	}
	if err := rec.Validate(); err != nil {
		return err
	}
	previous, exists := v.Approvals[rec.Name]
	if replacesHash == "" {
		if exists {
			return errors.New("application approval already exists; pass the reviewed descriptor hash to replace it")
		}
	} else {
		if !exists {
			return errors.New("application approval does not exist")
		}
		if replacesHash != previous.Hash {
			return errors.New("replaced approval does not match the reviewed descriptor hash")
		}
		if previous == rec {
			return errors.New("approval is unchanged")
		}
	}
	if !exists && len(v.Approvals) >= approval.MaxApprovals {
		return errors.New("too many application approvals")
	}
	for name, existing := range v.Approvals {
		if name != rec.Name && filepath.Clean(existing.Path) == filepath.Clean(rec.Path) {
			return errors.New("another approved application already uses this path")
		}
	}
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	if copy.Approvals == nil {
		copy.Approvals = make(map[string]approval.Record, 1)
	}
	copy.Approvals[rec.Name] = rec
	return v.applyDirectory(copy)
}

// RevokeApplication removes one approval; zero remaining records are fine
// because Marshal then omits the section entirely.
func (v *Vault) RevokeApplication(name string) error {
	if err := v.validate(); err != nil {
		return err
	}
	if _, exists := v.Approvals[name]; !exists {
		return errors.New("application approval does not exist")
	}
	copy, err := v.directoryCopy()
	if err != nil {
		return err
	}
	delete(copy.Approvals, name)
	return v.applyDirectory(copy)
}

// RemoteMCPCapture privately captures enabled owner-confirmed MCP records from
// one authenticated unchanged vault before ownership adoption. The retained
// authentication must match the canonical payload and the current on-disk
// ciphertext both before the capture is assembled and again at its return
// boundary; a replaced or edited database revokes the newly owned copies and
// returns only the fixed refusal. The returned capture survives later Vault
// edits, adoption and close and performs no network effect, second unlock or
// per-operation KDF.
func (v *Vault) RemoteMCPCapture(ctx context.Context, path string, digest [32]byte, profile string, bindings []mcpdirectory.Binding) (*mcpgrant.Capture, error) {
	return v.remoteMCPCapture(ctx, path, digest, profile, bindings, nil)
}

// remoteMCPCapture is the admission core. The mutate seam exists only for
// deterministic tests of the across-construction window; production callers
// pass nil. It must never mutate the vault's memory state, which would break
// the authenticated canonical-payload comparison.
func (v *Vault) remoteMCPCapture(ctx context.Context, path string, digest [32]byte, profile string, bindings []mcpdirectory.Binding, mutate func()) (*mcpgrant.Capture, error) {
	if v == nil || ctx == nil || ctx.Err() != nil {
		return nil, mcpgrant.ErrGrant
	}
	if verifyVaultCapture(ctx, path, v) != nil {
		return nil, mcpgrant.ErrGrant
	}
	if digest == ([32]byte{}) || digest != v.revision {
		return nil, mcpgrant.ErrGrant
	}
	if v.OwnerStore != nil && v.OwnerStore.Pending != nil {
		return nil, mcpgrant.ErrGrant
	}
	if !v.HasMCPContext(profile) {
		return nil, mcpgrant.ErrGrant
	}
	if v.RemoteMCP == nil {
		return nil, mcpgrant.ErrGrant
	}
	records, err := ConfirmedMCPRecords(v.RemoteMCP, bindings)
	if err != nil {
		return nil, err
	}
	defer clearConfirmedMCPRecords(records)
	capture, err := mcpgrant.NewCapture(ctx, profile, 0, digest, records)
	if err != nil {
		return nil, err
	}
	// A fresh adoption session starts at revision zero; binding that revision
	// makes later database edits invalidate the choice instead of silently
	// adopting changed endpoints or credentials. The origin must still be the
	// authenticated current ciphertext once the owned copies exist.
	if mutate != nil {
		mutate()
	}
	if verifyVaultCapture(ctx, path, v) != nil {
		capture.Close(ctx)
		return nil, mcpgrant.ErrGrant
	}
	return capture, nil
}

// confirmedMCPRecords admits a concrete non-empty confirmed choice against the
// live directory: no duplicate accounts and every binding must still match the
// live enabled binding exactly.
func ConfirmedMCPRecords(directory *mcpdirectory.Directory, bindings []mcpdirectory.Binding) ([]mcpgrant.Record, error) {
	if directory == nil || len(bindings) == 0 || len(bindings) > mcpdirectory.MaxSelections {
		return nil, mcpgrant.ErrGrant
	}
	records := make([]mcpgrant.Record, 0, len(bindings))
	seen := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		if _, dup := seen[binding.AccountID]; dup {
			return nil, mcpgrant.ErrGrant
		}
		seen[binding.AccountID] = struct{}{}
		live, err := directory.CurrentBinding(binding.AccountID)
		if err != nil || live != binding {
			return nil, mcpgrant.ErrGrant
		}
		records = append(records, mcpgrant.Record{
			ServerID:  binding.ServerID,
			AccountID: binding.AccountID,
			Server:    directory.Servers[binding.ServerID],
			Account:   directory.Accounts[binding.AccountID],
		})
	}
	for i, binding := range bindings {
		if _, exists := directory.JackBindings[binding.AccountID]; exists {
			jackBinding, copyErr := directory.JackBindingCopy(binding.AccountID)
			if copyErr != nil {
				clearConfirmedMCPRecords(records)
				return nil, mcpgrant.ErrGrant
			}
			records[i] = mcpgrant.WithJackBinding(records[i], jackBinding)
			jackBinding.Clear()
		}
	}
	return records, nil
}

func clearConfirmedMCPRecords(records []mcpgrant.Record) {
	for i := range records {
		records[i].ClearJackBinding()
	}
}

// LegacyOutputGuard captures authenticated version-1 credentials before Close.
// Version 2 requires the coordinator's confirmed linked-value admission instead.
func (v *Vault) LegacyOutputGuard(ctx context.Context, path string) (*outputguard.Snapshot, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || v.Version != 1 || verifyVaultCapture(ctx, path, v) != nil {
		return nil, outputguard.ErrGuard
	}
	snapshot, err := CredentialGuard(v)
	if err != nil || ctx.Err() != nil {
		return nil, outputguard.ErrGuard
	}
	return snapshot, nil
}

func CredentialGuard(v *Vault) (*outputguard.Snapshot, error) {
	patterns := make([][]byte, 0)
	total := 0
	add := func(value []byte) bool {
		if len(value) == 0 {
			return true
		}
		if len(patterns) == outputguard.MaxPatterns || len(value) > outputguard.MaxPatternSize || len(value) > outputguard.MaxPatternBytes-total {
			return false
		}
		patterns = append(patterns, value)
		total += len(value)
		return true
	}
	for _, target := range v.Targets {
		if !add(target.Password) || !add(target.PrivateKey) || (target.Proxy != nil && !add(target.Proxy.Password)) {
			return nil, outputguard.ErrGuard
		}
	}
	if journal := v.Rotation; journal != nil && journal.Phase != RotationCancelled && journal.Phase != RotationArchived {
		var seen [][]byte
		for _, target := range v.Targets {
			if len(target.PrivateKey) != 0 {
				seen = append(seen, target.PrivateKey)
			}
		}
		for _, secret := range [][]byte{journal.Original.PrivateKey, journal.NewPrivate} {
			if len(secret) == 0 {
				continue
			}
			duplicate := false
			for _, existing := range seen {
				if bytes.Equal(existing, secret) {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			if !add(secret) {
				return nil, outputguard.ErrGuard
			}
			seen = append(seen, secret)
		}
	}
	for _, value := range v.SecretValues {
		if !add(value) {
			return nil, outputguard.ErrGuard
		}
	}
	if v.OwnerStore != nil && !add(v.OwnerStore.Master) {
		return nil, outputguard.ErrGuard
	}
	// Encoded forms are owned here and cleared once the snapshot is built.
	var derived [][]byte
	defer func() {
		for _, value := range derived {
			clear(value)
		}
	}()
	addDerived := func(value []byte) bool {
		derived = append(derived, value)
		return add(value)
	}
	if v.RemoteMCP != nil {
		for _, account := range v.RemoteMCP.Accounts {
			if !add(account.Auth.Secret) {
				return nil, outputguard.ErrGuard
			}
			if account.Auth.Kind == "basic" {
				joined := append([]byte(account.Auth.Username+":"), account.Auth.Secret...)
				encoded := base64.StdEncoding.AppendEncode(nil, joined)
				clear(joined)
				if !addDerived(encoded) {
					return nil, outputguard.ErrGuard
				}
			}
			for _, header := range account.Headers {
				if !add(header.Value) {
					return nil, outputguard.ErrGuard
				}
			}
		}
		for _, binding := range v.RemoteMCP.JackBindings {
			// Unpadded base64 also matches inside the padded forms.
			lower := hex.AppendEncode(nil, binding.Seed)
			std := base64.RawStdEncoding.AppendEncode(nil, binding.Seed)
			urlSafe := base64.RawURLEncoding.AppendEncode(nil, binding.Seed)
			if !add(binding.Seed) || !addDerived(lower) || !addDerived(bytes.ToUpper(lower)) || !addDerived(std) || (!bytes.Equal(std, urlSafe) && !addDerived(urlSafe)) {
				return nil, outputguard.ErrGuard
			}
		}
	}
	return outputguard.New(patterns)
}

// StateProfile resolves an account to its credential name without validating.
func StateProfile(v *Vault, serverID, account string) (string, bool) {
	server, ok := v.Servers[serverID]
	if !ok {
		return "", false
	}
	profile, ok := server.Accounts[account]
	return profile, ok
}
