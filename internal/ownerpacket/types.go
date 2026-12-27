// Package ownerpacket authenticates the private human-owner channel.
package ownerpacket

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/sshproxy"
	"github.com/PHPCraftdream/ssjack/internal/sshstatus"
)

const (
	MaxWire      = 256 << 10
	MaxMessages  = 4096
	MaxApprovals = 32 // Mirrors vault.MaxApplicationApprovals.
	Lease        = 10 * time.Minute
)

var (
	ErrAuthentication = errors.New("owner channel authentication failed")
	ErrProtocol       = errors.New("invalid owner channel message")
	ErrExpired        = errors.New("owner channel expired")
	ErrUncertain      = errors.New("owner operation outcome unknown; inspect state before retrying")
	ErrReviewStale    = errors.New("reviewed application changed; re-open the approvals menu")
)

type DirectoryChange struct {
	Action   string   `json:"action"`
	ServerID string   `json:"server_id"`
	Account  string   `json:"account"`
	Fields   [][]byte `json:"fields"`
	// Report asks for key result codes, which older peers do not know.
	Report bool `json:"report,omitempty"`
}
type JackBindingChange struct {
	Action      string `json:"action"`
	AccountID   string `json:"account_id"`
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
	URL         string `json:"url,omitempty"` // direct route instead of SSH
	Encryption  string `json:"encryption,omitempty"`
	Era         string `json:"era"`
	Token       string `json:"token,omitempty"`
}

type SecretChange struct {
	Action            string `json:"action"`
	AliasID           string `json:"alias_id"`
	Name              string `json:"name"`
	ServerID          string `json:"server_id"`
	PreviousReference string `json:"previous_ref"`
	Value             []byte `json:"value"`
}
type Export struct {
	Servers      map[string][]string    `json:"servers"`
	RemoteMCP    []mcpdirectory.Binding `json:"remote_mcp,omitempty"`
	Global       bool                   `json:"global"`
	Destination  string                 `json:"destination"`
	Confirmation string                 `json:"confirmation"`
}
type Inspect struct {
	Path     string `json:"path"`
	Password []byte `json:"password"`
}

type ApprovalChange struct {
	ApplicationName string `json:"application_name"`
	ApplicationPath string `json:"application_path,omitempty"`
	ReviewedHash    string `json:"reviewed_hash"`
	ReplacesHash    string `json:"replaces_hash,omitempty"`
}

// SessionChange lists, attaches or detaches connections of the running session.
type SessionChange struct {
	Action    string `json:"action"`
	AccountID string `json:"account_id"`
}

// Command is a closed operation union; it cannot ask for a credential getter.
type Command struct {
	Operation   string             `json:"operation"`
	Revision    *uint64            `json:"revision,omitempty"`
	Plan        uint64             `json:"plan,omitempty"`
	Directory   *DirectoryChange   `json:"directory,omitempty"`
	Secret      *SecretChange      `json:"secret,omitempty"`
	Export      *Export            `json:"export,omitempty"`
	Inspect     *Inspect           `json:"inspect,omitempty"`
	Approval    *ApprovalChange    `json:"approval,omitempty"`
	Recovery    string             `json:"recovery,omitempty"`
	Rotation    *Rotation          `json:"rotation,omitempty"`
	JackBinding *JackBindingChange `json:"jack_binding,omitempty"`
	Session     *SessionChange     `json:"session,omitempty"`
}

func (c *Command) Clear() {
	if c == nil {
		return
	}
	if c.Directory != nil {
		for _, field := range c.Directory.Fields {
			clear(field)
		}
	}
	if c.Secret != nil {
		clear(c.Secret.Value)
	}
	if c.JackBinding != nil {
		clear(c.JackBinding.Seed)
		clear(c.JackBinding.ServerKey)
	}
	if c.Inspect != nil {
		clear(c.Inspect.Password)
	}
}

type Account struct {
	Name, Profile, User, Authentication, Usage string
}
type ServerMetadata struct {
	ID, Name, Address string
	Fingerprints      []string
	Accounts          []Account
	Proxy             sshproxy.Metadata
}
type Binding struct{ Name, ServerID, Ref string }
type ApprovalRecord struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Hash string `json:"hash"`
}
type Metadata struct {
	Servers   []ServerMetadata
	Secrets   map[string]Binding
	RemoteMCP mcpdirectory.Metadata
	Approvals []ApprovalRecord
}
type Status struct {
	Revision, SavedRevision              uint64
	Saving, DatabaseFailed, Busy, Failed bool
	CipherDigest                         [32]byte
	SSH                                  *sshstatus.Status `json:"ssh,omitempty"`
}
type Conflict struct{ Kind, Subject string }
type ImportSecret struct {
	AliasID, Name, ServerID, ServerName string
	Length                              int
}
type Preview struct {
	Encrypted bool
	Servers   []ServerMetadata
	Secrets   []ImportSecret
	RemoteMCP mcpdirectory.Metadata
	Conflicts []Conflict
}
type ImportStatus struct {
	PlanID           uint64
	Phase            string
	Preview          Preview
	Conflicts        []Conflict
	Published, Total int
	DirectoryApplied bool
	ErrorCode        string
}

// Reply contains metadata and persistence evidence only, never stored values.
type Reply struct {
	ErrorCode string            `json:"error"`
	Metadata  Metadata          `json:"metadata"`
	Status    Status            `json:"status"`
	Import    ImportStatus      `json:"import"`
	Rotation  *RotationMetadata `json:"rotation,omitempty"`
	Session   []string          `json:"session,omitempty"`
}

func (c Command) valid() bool {
	importDecision := c.Operation == "confirm-import" || (c.Operation == "recovery" && (c.Recovery == "resume-import" || c.Recovery == "abort-import"))
	if c.Operation == "rotation" {
		return c.Revision != nil && c.Plan == 0 && !importDecision && c.Directory == nil && c.Secret == nil && c.Export == nil && c.Inspect == nil && c.Approval == nil && c.JackBinding == nil && c.Session == nil && c.Recovery == "" && validRotationCommand(c.Rotation)
	}
	if c.Rotation != nil || importDecision != (c.Plan != 0) {
		return false
	}
	bodies := 0
	for _, present := range []bool{c.Directory != nil, c.Secret != nil, c.Export != nil, c.Inspect != nil, c.Approval != nil, c.JackBinding != nil, c.Session != nil, c.Recovery != ""} {
		if present {
			bodies++
		}
	}
	if c.Operation == "snapshot" || c.Operation == "flush" {
		return c.Revision == nil && bodies == 0
	}
	if c.Revision == nil {
		return false
	}
	switch c.Operation {
	case "approve_application":
		return bodies == 1 && c.Approval != nil && validApproval(c.Approval, true)
	case "revoke_application":
		return bodies == 1 && c.Approval != nil && validApproval(c.Approval, false)
	case "confirm-import":
		return bodies == 0
	case "jack-binding-add", "jack-binding-replace", "jack-binding-remove":
		return bodies == 1 && c.JackBinding != nil && validJackBindingChange(c.Operation, c.JackBinding)
	case "session":
		if bodies != 1 || c.Session == nil {
			return false
		}
		if c.Session.Action == "list" {
			return c.Session.AccountID == ""
		}
		return (c.Session.Action == "attach" || c.Session.Action == "detach") && len(c.Session.AccountID) == 32
	case "directory":
		if bodies != 1 || c.Directory == nil {
			return false
		}
		counts := map[string]int{
			"add-server": 8, "rename-server": 1, "edit-server": 2, "add-account": 5, "edit-account": 5, "edit-proxy": 4,
			"remove-server": 1, "remove-account": 1,
			"add-mcp-server": 2, "edit-mcp-server": 3, "remove-mcp-server": 1,
			"add-mcp-account": 6, "edit-mcp-account": 6, "rename-mcp-account": 1, "remove-mcp-account": 1, "edit-mcp-header": 3,
		}
		count, ok := counts[c.Directory.Action]
		// SSH identity actions may append one non-empty key passphrase.
		switch c.Directory.Action {
		case "add-server", "add-account", "edit-account":
			if n := len(c.Directory.Fields); n == count+1 && len(c.Directory.Fields[n-1]) != 0 {
				count++
			}
		}
		if !ok || len(c.Directory.Fields) != count || len(c.Directory.ServerID) > 32 || len(c.Directory.Account) > 64 {
			return false
		}
		for _, field := range c.Directory.Fields {
			if len(field) > 16384 {
				return false
			}
		}
		return true
	case "secret":
		if bodies != 1 || c.Secret == nil || len(c.Secret.Value) > 16384 {
			return false
		}
		return c.Secret.Action == "add" || c.Secret.Action == "update" || c.Secret.Action == "remove"
	case "export":
		if bodies != 1 || c.Export == nil || len(c.Export.Servers) > 64 || len(c.Export.RemoteMCP) > mcpdirectory.MaxAccounts || c.Export.Destination == "" || len(c.Export.Destination) > 4096 {
			return false
		}
		if c.Export.Confirmation != "" && c.Export.Confirmation != "EXPORT PLAINTEXT" {
			return false
		}
		accounts := 0
		for server, selected := range c.Export.Servers {
			if len(server) != 32 || len(selected) == 0 {
				return false
			}
			accounts += len(selected)
			for _, name := range selected {
				if len(name) == 0 || len(name) > 64 {
					return false
				}
			}
		}
		if accounts > 64 {
			return false
		}
		mcpAccounts, mcpServers, seen := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, binding := range c.Export.RemoteMCP {
			serverID, serverErr := hex.DecodeString(binding.ServerID)
			accountID, accountErr := hex.DecodeString(binding.AccountID)
			if serverErr != nil || accountErr != nil || len(serverID) != 16 || len(accountID) != 16 || hex.EncodeToString(serverID) != binding.ServerID || hex.EncodeToString(accountID) != binding.AccountID || bytes.Equal(serverID, make([]byte, 16)) || bytes.Equal(accountID, make([]byte, 16)) || binding.ServerRevision == 0 || binding.AccountRevision == 0 || seen[binding.AccountID] {
				return false
			}
			seen[binding.AccountID], mcpServers[binding.ServerID] = true, true
			mcpAccounts[binding.AccountID] = true
		}
		if len(mcpServers) > mcpdirectory.MaxServers || (len(mcpAccounts) == 0 && accounts == 0 && !c.Export.Global) {
			return false
		}
		return len(mcpAccounts) <= 64
	case "inspect-import":
		return bodies == 1 && c.Inspect != nil && len(c.Inspect.Path) > 0 && len(c.Inspect.Path) <= 4096 && len(c.Inspect.Password) <= 16384
	case "recovery":
		if bodies != 1 {
			return false
		}
		switch c.Recovery {
		case "retry-db", "resume-import", "abort-import":
			return true
		}
	}
	return false
}

func (r Reply) valid() bool {
	if len(r.Session) > mcpdirectory.MaxSelections || !validCode(r.ErrorCode) || !validCode(r.Import.ErrorCode) || !validRotationMetadata(r.Rotation) || len(r.Metadata.Servers) > 64 || len(r.Metadata.Secrets) > 128 || !validApprovalRecords(r.Metadata.Approvals) || len(r.Import.Preview.Servers) > 64 || len(r.Import.Preview.Secrets) > 128 || len(r.Import.Conflicts) > 512 || len(r.Import.Preview.Conflicts) > 512 {
		return false
	}
	switch r.Import.Phase {
	case "", "inspecting", "staged", "applying", "partial", "complete":
	default:
		return false
	}
	if r.Import.Published < 0 || r.Import.Total < 0 || r.Import.Total > 128 || r.Import.Published > r.Import.Total {
		return false
	}
	for _, servers := range [][]ServerMetadata{r.Metadata.Servers, r.Import.Preview.Servers} {
		accounts := 0
		for _, server := range servers {
			accounts += len(server.Accounts)
		}
		if accounts > 64 {
			return false
		}
	}
	for _, preview := range []mcpdirectory.Metadata{r.Metadata.RemoteMCP, r.Import.Preview.RemoteMCP} {
		if len(preview.Servers) > mcpdirectory.MaxServers || len(preview.Accounts) > mcpdirectory.MaxAccounts || len(preview.JackBindings) > mcpdirectory.MaxAccounts || len(preview.Last) > 64 {
			return false
		}
		for _, summary := range preview.JackBindings {
			if mcpdirectory.ValidateBindingMetadata(summary) != nil {
				return false
			}
		}
		seenBindings := make(map[string]bool, len(preview.JackBindings))
		for _, summary := range preview.JackBindings {
			if seenBindings[summary.AccountID] {
				return false
			}
			seenBindings[summary.AccountID] = true
		}
		for _, account := range preview.Accounts {
			if len(account.HeaderNames) > 4 {
				return false
			}
		}
		for _, selected := range preview.Last {
			if len(selected) > mcpdirectory.MaxSelections {
				return false
			}
		}
	}
	if r.Status.SavedRevision > r.Status.Revision {
		return false
	}
	if status := r.Status.SSH; status != nil {
		if len(status.Profile) > 64 || (status.AdoptedKnown && (!status.DeliveredKnown || status.AdoptedRevision > status.DeliveredRevision)) || (status.DeliveredKnown && (!status.DesiredKnown || status.DeliveredRevision > status.DesiredRevision)) {
			return false
		}
	}
	return true
}

func (c Command) Valid() bool { return c.valid() }

func validJackBindingChange(operation string, change *JackBindingChange) bool {
	if change == nil || len(change.AccountID) != 32 || (operation != "jack-binding-remove" && (len(change.ServerID) != 32 || change.URL == "" && len(change.SSHServerID) != 32)) {
		return false
	}
	ids := []string{change.AccountID}
	if operation != "jack-binding-remove" {
		ids = append(ids, change.ServerID)
		if change.URL == "" {
			ids = append(ids, change.SSHServerID)
		}
	}
	for _, id := range ids {
		decoded, err := hex.DecodeString(id)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != id || bytes.Equal(decoded, make([]byte, 16)) {
			return false
		}
	}
	if operation == "jack-binding-remove" {
		if change.Action != "remove" || change.Seed != nil || change.ServerKey != nil || change.ServerID != "" || change.AccountName != "" || change.UserKID != "" || change.ServerKID != "" || change.Audience != "" || change.Port != 0 || change.SSHServerID != "" || change.SSHAccount != "" || change.URL != "" || change.Encryption != "" || change.Era != "" {
			return false
		}
		_, err := mcpdirectory.ParseBindingToken(change.Token)
		return err == nil
	}
	if change.Action != operation[len("jack-binding-"):] || len(change.Seed) != 32 || len(change.ServerKey) != 32 || len(change.AccountName) == 0 || len(change.AccountName) > 64 || len(change.UserKID) != 43 || len(change.ServerKID) != 43 || len(change.Audience) == 0 || len(change.Audience) > 256 || change.Era != "legacy" || change.URL == "" && (len(change.SSHAccount) == 0 || len(change.SSHAccount) > 64 || change.Port < 1 || change.Port > 65535) {
		return false
	}
	binding := mcpdirectory.JackBinding{ServerID: change.ServerID, AccountName: change.AccountName, Seed: change.Seed, UserKID: change.UserKID, ServerKey: change.ServerKey, ServerKID: change.ServerKID, Audience: change.Audience, Port: change.Port, SSHServerID: change.SSHServerID, SSHAccount: change.SSHAccount, URL: change.URL, Encryption: change.Encryption, Era: change.Era}
	if mcpdirectory.ValidateJackBinding(binding) != nil || !namePatternOwner(change.AccountName) || change.URL == "" && !namePatternOwner(change.SSHAccount) {
		return false
	}
	if operation == "jack-binding-add" {
		return change.Token == ""
	}
	_, err := mcpdirectory.ParseBindingToken(change.Token)
	return err == nil
}

func namePatternOwner(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for i, c := range value {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (i > 0 && (c == '.' || c == '_' || c == '-'))) {
			return false
		}
	}
	return true
}

func (c ApprovalChange) Valid() bool {
	revision := uint64(0)
	return (Command{Operation: "approve_application", Revision: &revision, Approval: &c}).valid()
}

func validApprovalRecords(records []ApprovalRecord) bool {
	if len(records) > MaxApprovals {
		return false
	}
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		if len(record.Name) == 0 || len(record.Name) > 32 || record.Name[0] < 'a' || record.Name[0] > 'z' || seen[record.Name] || len(record.Path) == 0 || len(record.Path) > 512 || len(record.Hash) != 64 {
			return false
		}
		seen[record.Name] = true
		for i := 1; i < len(record.Name); i++ {
			c := record.Name[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
		for i := 0; i < len(record.Path); i++ {
			if record.Path[i] < 0x20 || record.Path[i] == 0x7f {
				return false
			}
		}
		normalized := bytes.ReplaceAll([]byte(record.Path), []byte{'\\'}, []byte{'/'})
		cleaned := string(normalized)
		absolute := strings.HasPrefix(cleaned, "/") || len(cleaned) >= 3 && cleaned[1] == ':' && cleaned[2] == '/' && ((cleaned[0] >= 'A' && cleaned[0] <= 'Z') || (cleaned[0] >= 'a' && cleaned[0] <= 'z'))
		if !absolute || path.Clean(cleaned) != cleaned {
			return false
		}
		for i := 0; i < len(record.Hash); i++ {
			c := record.Hash[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func validApproval(change *ApprovalChange, approve bool) bool {
	if len(change.ApplicationName) == 0 || len(change.ApplicationName) > 64 {
		return false
	}
	// The all-zero digest is rejected to match the repository's existing digest rule (internal/vault/internal/core/rotation.go).
	hash := func(value string) bool {
		if len(value) != 64 {
			return false
		}
		decoded, err := hex.DecodeString(value)
		return err == nil && hex.EncodeToString(decoded) == value && !bytes.Equal(decoded, make([]byte, 32))
	}
	if !hash(change.ReviewedHash) {
		return false
	}
	if approve {
		return validApprovalPath(change.ApplicationPath) && (change.ReplacesHash == "" || hash(change.ReplacesHash))
	}
	return change.ApplicationPath == "" && hash(change.ReplacesHash)
}

func validApprovalPath(value string) bool {
	if len(value) == 0 || len(value) > 512 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	normalized := bytes.ReplaceAll([]byte(value), []byte{'\\'}, []byte{'/'})
	cleaned := string(normalized)
	absolute := strings.HasPrefix(cleaned, "/") || len(cleaned) >= 3 && cleaned[1] == ':' && cleaned[2] == '/' && ((cleaned[0] >= 'A' && cleaned[0] <= 'Z') || (cleaned[0] >= 'a' && cleaned[0] <= 'z'))
	return absolute && path.Clean(cleaned) == cleaned
}

func (c DirectoryChange) Valid() bool {
	revision := uint64(0)
	return (Command{Operation: "directory", Revision: &revision, Directory: &c}).valid()
}
