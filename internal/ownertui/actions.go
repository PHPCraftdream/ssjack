package ownertui

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerjackflow"
	"github.com/PHPCraftdream/ssjack/internal/ownermcp"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func (m *Model) describe() string {
	at := m.at
	if m.form != nil {
		at = m.form.origin
	}
	if at.screen == importScreen {
		return "Import preview — nothing is applied until you confirm"
	}
	if at.screen >= mcpDirectoryScreen && at.screen <= mcpAccountScreen {
		return ownermcp.Describe(at.server, at.account, m.metadata.RemoteMCP)
	}
	label := "Database / Global scope"
	for _, server := range m.metadata.Servers {
		if server.ID != at.server {
			continue
		}
		label = "Server " + escaped(server.Name) + " / " + escaped(server.Address)
		label += "\n" + proxySummary(server.Proxy)
		for _, fingerprint := range server.Fingerprints {
			label += "\nHost key: " + escaped(fingerprint)
		}
		for _, account := range server.Accounts {
			if account.Name == at.account {
				label += "\nAccount " + escaped(account.Name) + " / login " + escaped(account.User) + " / " + escaped(account.Authentication) + " / usage " + escaped(account.Usage)
			}
		}
	}
	if secret, exists := m.metadata.Secrets[at.secret]; exists {
		label += "\nSecret " + escaped(secret.Name) + " / write {{" + escaped(secret.Name) + "}} in an agent's SSH command or mcp-jack call"
		if secret.Ref != "" {
			label += "\nIts value is not in this database (it was in the removed application store); set it again."
		}
	}
	return label
}

func input(label, help string, limit int, secret bool, value string) field {
	return field{label: label, help: help, limit: limit, secret: secret, value: []byte(value)}
}

func encryptionInput(mode string) field {
	return input("Encryption", "off, optional (encrypt if the server offers it) or required (never send a plain request).", 8, false, mode)
}

func (m *Model) openForm(action string) {
	if m.jackController != nil && (m.jackController.Status() == ownerjackflow.StatePendingSave || m.jackController.Status() == ownerjackflow.StateStaged) {
		m.message = "MCP-JACK save is pending; press R to retry saving only or A to abandon."
		return
	}
	f := &form{action: action, origin: m.at, revision: m.status.Database.Revision, planID: m.imp.PlanID}
	switch action {
	case "add-jack-binding":
		f.fields = []field{input("SSH server", "Configured SSH server name.", 256, false, ""), input("SSH account", "Agent-eligible SSH account name.", 256, false, ""), input("Audience", "MCP-JACK audience.", 256, false, ""), input("Loopback gateway port", "TCP port 1-65535.", 5, false, ""), input("Server public key", "Strict canonical unpadded base64url Ed25519 key.", 128, true, ""), input("Invite", "Enrollment invite; hidden.", 4096, true, ""), input("Expected admin", "true or false.", 5, false, "")}
		f.fields = append(f.fields, encryptionInput("optional"))
	case "edit-jack-encryption":
		binding, _ := m.jackBindingMetadata(f.origin.account)
		f.scopeLabel = "The server must accept the new mode before it is saved."
		f.fields = []field{encryptionInput(mcpdirectory.EncryptionMode(binding.Encryption))}
	case "replace-jack-binding":
		binding, ok := m.jackBindingMetadata(f.origin.account)
		if !ok {
			m.message = jackMessage(ownerjackflow.ErrStaleBinding, "")
			return
		}
		token, err := mcpdirectory.ParseBindingToken(binding.Token)
		if err != nil || token.IsZero() {
			m.message = jackMessage(ownerjackflow.ErrStaleBinding, "")
			return
		}
		f.jackToken, f.jackHasToken = token, true
		f.scopeLabel = "Captured binding token: " + escaped(token.Encode())
		f.fields = []field{input("SSH server", "Configured SSH server name.", 256, false, ""), input("SSH account", "Agent-eligible SSH account name.", 256, false, ""), input("Audience", "MCP-JACK audience.", 256, false, ""), input("Loopback gateway port", "TCP port 1-65535.", 5, false, ""), input("Server public key", "Strict canonical unpadded base64url Ed25519 key.", 128, true, ""), input("Invite", "Enrollment invite; hidden.", 4096, true, ""), input("Expected admin", "true or false.", 5, false, "")}
		f.fields = append(f.fields, encryptionInput(mcpdirectory.EncryptionMode(binding.Encryption)))
	case "remove-jack-binding":
		id := f.origin.account
		if m.jackController != nil && m.jackController.Status() == ownerjackflow.StateStaged {
			m.message = jackMessage(ownerjackflow.ErrControllerState, "")
			return
		}
		b, ok := m.jackBindingMetadata(id)
		if !ok {
			m.message = jackMessage(ownerjackflow.ErrStaleBinding, "")
			return
		}
		token, err := mcpdirectory.ParseBindingToken(b.Token)
		if err != nil || token.IsZero() {
			m.message = jackMessage(ownerjackflow.ErrStaleBinding, "")
			return
		}
		m.jackController = ownerjackflow.NewController()
		if err = m.jackController.StageRemove(id, token); err != nil {
			m.message = jackMessage(err, "")
			m.jackController = nil
			return
		}
		f.scopeLabel = "Remove MCP-JACK binding for account " + escaped(id) + " with captured binding token " + escaped(token.Encode()) + "."
		f.fields = []field{input("Confirmation", "Type REMOVE to remove this binding.", 16, false, "")}
	case "add-server":
		f.fields = []field{
			input("Server name", "Unique ASCII name, 1–64 characters.", 64, false, ""),
			input("Address", "Explicit host:port; no network discovery.", 1024, false, ""),
			input("Account name", "Named SSH identity on this server.", 64, false, "main"),
		}
		f.fields = append(f.fields, accountFields()...)
		f.fields = append(f.fields, input("Host keys", "Verified bare OpenSSH public keys, separated by |. Never trust an unverified scan.", 16384, false, ""), passphraseInput())
	case "add-account", "edit-account":
		f.fields = []field{input("Account name", "Existing names replace that account only after Apply.", 64, false, m.at.account)}
		f.fields = append(f.fields, accountFields()...)
		f.fields = append(f.fields, passphraseInput())
		for _, server := range m.metadata.Servers {
			if server.ID != m.at.server {
				continue
			}
			for _, account := range server.Accounts {
				if account.Name == m.at.account {
					f.fields[1].value = []byte(account.User)
					f.fields[2].value = []byte(account.Authentication)
					f.fields[4].value = []byte(account.Usage)
				}
			}
		}
	case "edit-server":
		address := ""
		for _, server := range m.metadata.Servers {
			if server.ID == m.at.server {
				address = server.Address
			}
		}
		f.fields = []field{
			input("Address", "Explicit host:port, applied to every account on this server.", 1024, false, address),
			input("Replacement host keys", "Blank keeps verified keys; otherwise bare verified public keys separated by |.", 16384, false, ""),
		}
	case "edit-proxy":
		m.prepareProxyForm(f)
	case "rename-server":
		f.fields = []field{input("Server name", "Stable identity and secret scopes are preserved.", 64, false, "")}
	case "export":
		if err := m.prepareExportForm(f); err != nil {
			m.message = "Export scope is unavailable."
			return
		}
	case "add-secret", "edit-secret":
		name := ""
		if action == "edit-secret" {
			name = m.metadata.Secrets[m.at.secret].Name
		}
		f.fields = []field{
			input("Secret name", "The key: {{NAME}} in a command stands for the value. Unique in this scope.", 64, false, name),
			input("Value", "Text of 4 to 16384 bytes; never displayed or sent to logs.", 16384, true, ""),
		}
	case "remove-secret":
		f.fields = []field{input("Confirmation", "Type REMOVE to remove the selected named secret.", 16, false, "")}
	case "remove-server", "remove-account":
		f.scopeLabel = "The stored key or password is deleted; the remote server is not changed."
		f.fields = []field{input("Confirmation", "Type REMOVE. The last account of a server is removed with the server.", 16, false, "")}
	case "export-ssh", "export-secret", "export-jack-key", "export-mcp-credential":
		f.scopeLabel = "WARNING: the file is NOT encrypted. Everybody who can read it can use the credential."
		f.fields = []field{
			input("Destination", "A new private file; never overwritten.", 4096, false, ""),
			input("Confirmation", "Type EXPORT PLAINTEXT.", 32, false, ""),
		}
	case "import-secret":
		f.fields = []field{
			input("Secret name", "The key: {{NAME}} in a command stands for the value. Must be new in this scope.", 64, false, ""),
			input("Value file", "Text file with the value; one line break at the end is not part of it. The file stays on disk.", 4096, false, ""),
		}
	case "import-jack-key":
		f.fields = []field{
			input("MCP server name", "Entry for the mcp-jack server; it is added when missing.", 64, false, ""),
			input("MCP account name", "New account entry for this key.", 64, false, ""),
			input("Key file", "Client credential file. The server must accept the key before it is saved.", 4096, false, ""),
			input("SSH server", "Optional: reach the server through this stored SSH server.", 64, false, ""),
			input("SSH account", "Account of that SSH server; it must allow agent usage.", 64, false, ""),
			input("Encryption", "off, optional or required. Empty: required for http to another computer, otherwise optional.", 8, false, ""),
		}
	case "pending":
		f.fields = []field{input("Action", "retry-db, resume-import or abort-import; no automatic replay.", 32, false, "")}
	case "import", "import-confirm":
		if !m.prepareImportForm(f) {
			return
		}
	default:
		for _, descriptor := range ownermcp.Fields(action, m.at.server, m.at.account, m.metadata.RemoteMCP) {
			f.fields = append(f.fields, input(descriptor.Label, descriptor.Help, descriptor.Limit, descriptor.Secret, descriptor.Value))
		}
		if len(f.fields) == 0 {
			m.message = "Unsupported owner action."
			return
		}
	}
	m.push(location{screen: formScreen})
	m.form = f
}

func accountFields() []field {
	return []field{
		input("SSH login", "Remote operating-system user.", 256, false, ""),
		input("Authentication", "key or password; exactly one identity.", 16, false, "key"),
		input("Credential", "Password, or existing private-key file path. Blank keeps an existing credential.", 4096, true, ""),
		input("Usage", "both, human or agent.", 8, false, "both"),
	}
}

const passphraseLabel = "Key passphrase"

// passphraseInput is shown only for a new key file; see form.hidden.
func passphraseInput() field {
	return input(passphraseLabel, "Optional: only for an encrypted private-key file. Leave empty otherwise.", 16384, true, "")
}

func (m *Model) perform(f *form) error {
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave && f.action != "retry-jack-binding" {
		return ownerjackflow.ErrControllerState
	}
	value := func(index int) string { return string(f.fields[index].value) }
	switch f.action {
	case "add-jack-binding", "replace-jack-binding":
		return ownerjackflow.ErrFlow // locally validated into a confirmation form before dispatch
	case "confirm-jack-binding":
		confirmation := "ENROLL"
		if f.jackHasToken && !f.jackToken.IsZero() {
			confirmation = "REPLACE"
		}
		if len(f.fields) != 1 || m.jackController == nil || m.jackController.Status() != ownerjackflow.StateStaged || string(f.fields[0].value) != confirmation || m.jackProvider == nil {
			return ownerjackflow.ErrFlow
		}
		p := m.jackProvider(f.revision)
		if p == nil {
			return ownerjackflow.ErrFlow
		}
		enroller := ownerjackflow.Enroller(ownerjackflow.EnrollerFunc(ownerjack.Enroll))
		if m.jackEnroll != nil {
			enroller = ownerjackflow.EnrollerFunc(m.jackEnroll)
		}
		return m.jackController.Confirm(m.ctx, p, enroller, jackSaver{backend: scopeBackend(m.backend, f.revision, 0)})
	case "remove-jack-binding":
		if len(f.fields) != 1 || string(f.fields[0].value) != "REMOVE" || m.jackController == nil {
			return ownerjackflow.ErrFlow
		}
		return m.jackController.ConfirmRemove(m.ctx, jackSaver{backend: scopeBackend(m.backend, f.revision, 0)})
	case "retry-jack-binding":
		if m.jackController == nil || m.jackController.Status() != ownerjackflow.StatePendingSave {
			return ownerjackflow.ErrControllerState
		}
		return m.jackController.RetrySave(m.ctx, jackSaver{backend: scopeBackend(m.backend, m.backend.Status().Database.Revision, 0)})
	case "export":
		return m.performExport(f)
	case "import", "import-confirm":
		return m.performImport(f)
	case "add-server", "add-account", "edit-account", "rename-server", "edit-server", "edit-proxy",
		"add-mcp-server", "edit-mcp-server", "remove-mcp-server", "add-mcp-account", "edit-mcp-account", "rename-mcp-account", "remove-mcp-account", "edit-mcp-header":
		unencrypted, err := owneredit.Dispatch(m.backend, directoryChange(f))
		if unencrypted {
			m.notice = owneredit.UnencryptedKeyNotice
		}
		return err
	case "pending":
		return m.performPending(value(0))
	case "remove-server", "remove-account", "import-secret", "import-jack-key", "edit-jack-encryption", "export-ssh", "export-secret", "export-jack-key", "export-mcp-credential":
		return m.performCredential(f)
	case "add-secret", "edit-secret", "remove-secret":
		return m.submitSecret(f)
	}
	return errForm
}

// jackSaver adapts the backend's optional JACK mutations to ownerjackflow.
type jackSaver struct{ backend Backend }

func (s jackSaver) Add(id string, b mcpdirectory.JackBinding) (ownerjackflow.MutationOutcome, error) {
	v, ok := s.backend.(interface {
		AddMCPJackBinding(string, mcpdirectory.JackBinding) error
	})
	if !ok {
		return ownerjackflow.MutationNotApplied, ownerjackflow.ErrSave
	}
	err := v.AddMCPJackBinding(id, b)
	if err != nil {
		return ownerjackflow.MutationUnknown, ownerjackflow.ErrSave
	}
	return ownerjackflow.MutationApplied, nil
}
func (s jackSaver) Replace(id string, t mcpdirectory.BindingToken, b mcpdirectory.JackBinding) (ownerjackflow.MutationOutcome, error) {
	v, ok := s.backend.(interface {
		ReplaceMCPJackBinding(string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) error
	})
	if !ok {
		return ownerjackflow.MutationNotApplied, ownerjackflow.ErrSave
	}
	err := v.ReplaceMCPJackBinding(id, t, b)
	if err != nil {
		return ownerjackflow.MutationUnknown, ownerjackflow.ErrSave
	}
	return ownerjackflow.MutationApplied, nil
}
func (s jackSaver) Remove(id string, t mcpdirectory.BindingToken) (ownerjackflow.MutationOutcome, error) {
	v, ok := s.backend.(interface {
		RemoveMCPJackBinding(string, mcpdirectory.BindingToken) error
	})
	if !ok {
		return ownerjackflow.MutationNotApplied, ownerjackflow.ErrRemoveSave
	}
	err := v.RemoveMCPJackBinding(id, t)
	if err != nil {
		return ownerjackflow.MutationUnknown, ownerjackflow.ErrRemoveSave
	}
	return ownerjackflow.MutationApplied, nil
}
func (s jackSaver) CurrentBinding(id string) (mcpdirectory.JackBindingMetadata, bool, error) {
	md, err := s.backend.Metadata()
	if err != nil {
		return mcpdirectory.JackBindingMetadata{}, false, ownerjackflow.ErrResolve
	}
	for _, b := range md.RemoteMCP.JackBindings {
		if b.AccountID == id {
			return b, true, nil
		}
	}
	return mcpdirectory.JackBindingMetadata{}, false, nil
}
func (s jackSaver) CurrentRevision() uint64 { return s.backend.Status().Database.Revision }
func (s jackSaver) Flush(c context.Context) error {
	if err := s.backend.Flush(c); err != nil {
		return ownerjackflow.ErrSave
	}
	return nil
}
func (s jackSaver) Durable(r uint64) bool {
	x := s.backend.Status()
	return x.Database.Revision == r && x.Database.SavedRevision == r && !x.Database.Pending && x.Database.Err == nil && !x.Busy && x.Err == nil
}

func decodeJackServerKey(encoded string) ([]byte, error) {
	key, e := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if e != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != encoded {
		clear(key)
		return nil, errForm
	}
	return key, nil
}
func (m *Model) jackBindingAccount(id string) (mcpdirectory.AccountMetadata, bool) {
	for _, a := range m.metadata.RemoteMCP.Accounts {
		if a.ID == id {
			return a, true
		}
	}
	return mcpdirectory.AccountMetadata{}, false
}

func (m *Model) jackBindingMetadata(id string) (mcpdirectory.JackBindingMetadata, bool) {
	for _, b := range m.metadata.RemoteMCP.JackBindings {
		if b.AccountID == id {
			return b, true
		}
	}
	return mcpdirectory.JackBindingMetadata{}, false
}

func (m *Model) abandonJack() string {
	if m.jackController == nil {
		return ""
	}
	kid := m.jackController.KID()
	m.jackController.Abandon()
	m.jackController = nil
	if kid != "" {
		m.orphanKID = kid
	}
	return kid
}

func (m *Model) prepareJackConfirmation(f *form) error {
	if len(f.fields) != 8 || m.jackProvider == nil {
		return ownerjackflow.ErrFlow
	}
	if m.jackController != nil && (m.jackController.Status() == ownerjackflow.StatePendingSave || m.jackController.Status() == ownerjackflow.StateStaged) {
		return ownerjackflow.ErrControllerState
	}
	a, ok := m.jackBindingAccount(f.origin.account)
	if !ok {
		return ownerjackflow.ErrFlow
	}
	b, hasBinding := m.jackBindingMetadata(a.ID)
	var bindingToken mcpdirectory.BindingToken
	switch f.action {
	case "add-jack-binding":
		if hasBinding {
			return ownerjackflow.ErrStaleBinding
		}
	case "replace-jack-binding":
		if !hasBinding || !f.jackHasToken || f.jackToken.IsZero() {
			return ownerjackflow.ErrStaleBinding
		}
		current, err := mcpdirectory.ParseBindingToken(b.Token)
		if err != nil || current != f.jackToken {
			return ownerjackflow.ErrStaleBinding
		}
		bindingToken = f.jackToken
	}
	if !a.Enabled {
		return ownerjackflow.ErrFlow
	}
	var ms mcpdirectory.ServerMetadata
	for _, x := range m.metadata.RemoteMCP.Servers {
		if x.ID == a.ServerID {
			ms = x
			break
		}
	}
	if ms.ID == "" || !ms.Enabled {
		return ownerjackflow.ErrFlow
	}
	var sshID, sshServerName, sshName string
	matches := 0
	for _, s := range m.metadata.Servers {
		if s.Name != string(f.fields[0].value) {
			continue
		}
		for _, ac := range s.Accounts {
			if ac.Name == string(f.fields[1].value) && (ac.Usage == "" || ac.Usage == "agent" || ac.Usage == "both") {
				sshID, sshServerName, sshName = s.ID, s.Name, ac.Name
				matches++
			}
		}
	}
	port, e := strconv.Atoi(string(f.fields[3].value))
	if e != nil || port < 1 || port > 65535 {
		return ownerjackflow.ErrFlow
	}
	key, e := decodeJackServerKey(string(f.fields[4].value))
	if e != nil {
		return ownerjackflow.ErrFlow
	}
	adm := string(f.fields[6].value)
	audience := string(f.fields[2].value)
	encryption, e := mcpdirectory.ParseEncryption(string(f.fields[7].value))
	if e != nil || (adm != "true" && adm != "false") || matches != 1 || sshID == "" || sshName == "" || audience == "" || len(audience) > 256 || len(f.fields[5].value) == 0 {
		clear(key)
		return ownerjackflow.ErrFlow
	}
	fingerprint := ownerjack.BindingFingerprint(key)
	cfg := ownerjackflow.Config{AccountID: a.ID, AccountName: a.Name, ServerID: a.ServerID, SSHServerID: sshID, SSHAccount: sshName, Audience: audience, Port: port, Encryption: encryption, ExpectedAdmin: adm == "true", Invite: append([]byte(nil), f.fields[5].value...), ServerKey: key}
	if f.action == "replace-jack-binding" {
		cfg.Token = bindingToken
		cfg.Replace = true
	}
	m.jackController = ownerjackflow.NewController()
	if err := m.jackController.StageEnrollment(cfg); err != nil {
		clear(cfg.Invite)
		clear(cfg.ServerKey)
		return err
	}
	sshRoute := sshServerName + " / " + sshName
	for i := range f.fields {
		clear(f.fields[i].value)
	}
	f.action = "confirm-jack-binding"
	f.scopeLabel = "MCP server: " + escaped(ms.Name) + "\nMCP account: " + escaped(a.Name) + "\nAudience: " + escaped(audience) + "\nPort: " + strconv.Itoa(port) + "\nSSH route: " + escaped(sshRoute) + "\nEncryption: " + mcpdirectory.EncryptionMode(encryption) + "\nExpected admin: " + adm + "\nFingerprint: " + escaped(fingerprint)
	if cfg.Replace {
		f.scopeLabel += "\nREPLACE captured binding token: " + escaped(cfg.Token.Encode())
	}
	f.scopeLabel += "\nWARNING: Confirming fingerprint does not authenticate the key's source."
	confirm := "ENROLL"
	if cfg.Replace {
		confirm = "REPLACE"
	}
	f.fields = []field{input("Confirmation", "Type "+confirm+" to use the invite.", 16, false, "")}
	f.focus = 0
	return nil
}
func jackMessage(err error, kid string) string {
	switch {
	case err == nil:
		return "MCP-JACK binding saved durably."
	case errors.Is(err, ownerjackflow.ErrDefinite):
		return "MCP-JACK enrollment failed before it could be attempted; no binding was saved. Check route configuration and retry only after correction."
	case errors.Is(err, ownerjackflow.ErrUncertain):
		return "Enrollment outcome uncertain (KID " + kid + "). Do not retry. Ask the gateway administrator to remove this KID if it was registered and to revoke the invite if it is still unused."
	case errors.Is(err, ownerjackflow.ErrBindingChanged):
		return "Binding changed after enrollment (KID " + kid + "); ask the gateway administrator to remove the orphan key. Do not retry enrollment."
	case errors.Is(err, ownerjackflow.ErrAdminMismatch):
		return "Administrator status did not match (KID " + kid + "); no binding was saved. Ask the gateway administrator to remove this enrollment."
	case errors.Is(err, ownerjackflow.ErrResultVerification):
		return "Enrollment result verification failed (KID " + kid + "); no binding was saved locally. Ask the gateway administrator to remove the orphan key if present."
	case errors.Is(err, ownerjackflow.ErrResolve):
		return "MCP-JACK binding state could not be read back; nothing was repeated. If a save is pending press R to resolve it, otherwise refresh and start again."
	case errors.Is(err, ownerjackflow.ErrSave):
		return "MCP-JACK binding save failed; press R to retry save only. Do not enroll again."
	case errors.Is(err, ownerjackflow.ErrRemoveSave):
		return "MCP-JACK removal could not be saved durably; press R to retry persistence without repeating removal."
	case errors.Is(err, ownerjackflow.ErrStaleBinding):
		return "MCP-JACK binding changed or its captured token is stale; refresh metadata and confirm again. Nothing was sent or changed by this attempt."
	default:
		return "MCP-JACK binding operation failed; inspect gateway and persistence state."
	}
}

// TakeConnection returns and clears the request recorded by selecting a
// connection point. The caller obtains credentials through the manager only.
func (m *Model) TakeConnection() (Connection, bool) {
	if m.connection == nil {
		return Connection{}, false
	}
	taken := *m.connection
	m.connection = nil
	return taken, true
}

// Connected reports the finished handoff with a fixed message, never raw error
// text. Navigation location and cursor are kept so a new Program resumes there.
func (m *Model) Connected(code int, err error) {
	m.working, m.quitting, m.connection = false, false, nil
	if err != nil {
		m.message = "SSH connection failed or ended with an error; no database change was made."
		return
	}
	m.message = "SSH session ended (exit code " + strconv.Itoa(code) + ")."
}

// applyMetadata keeps focus on the same item across a refresh. If that exact
// item (label included) is gone, the cursor resets and Enter is blocked until
// the owner moves deliberately. Nothing is flagged before the first list was
// shown or while a form is open.
func (m *Model) applyMetadata(next vault.DirectoryMetadata, imports ownerdb.ImportStatus) {
	old := m.items()
	focused, tracked := item{}, m.form == nil && m.ready && m.cursor >= 0 && m.cursor < len(old)
	if tracked {
		focused = old[m.cursor]
	}
	m.metadata, m.imp = next, imports
	if !tracked {
		return
	}
	for i, candidate := range m.items() {
		if candidate == focused {
			m.cursor = i
			return
		}
	}
	m.cursor, m.reselect, m.message = 0, true, reselectMessage
}

// activate runs the selected item; only an explicit Enter may start a connection.
func (m *Model) activate(selected item, enter bool) tea.Cmd {
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
		m.message = "MCP-JACK save is pending; press R to retry saving only or A to abandon."
		return nil
	}
	switch selected.action {
	case "exit":
		if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
			m.abandonJack()
			m.message = "Pending MCP-JACK save abandoned."
			return nil
		}
		return m.requestClose()
	case "connect":
		if !enter {
			return nil
		}
		if !m.connectable(selected.target) {
			m.message = "That connection is no longer available."
			return nil
		}
		// The manager stays open: the caller needs it for the credential path.
		m.connection = &Connection{ServerID: selected.target.server, Account: selected.target.account, Revision: m.status.Database.Revision}
		return tea.Quit
	case "none":
		m.message = "No SSH connection is available; add a server account that permits human use."
	case "info":
		// Preview rows are read-only.
	case "import-cancel":
		m.back()
		if m.command != nil {
			m.command.Cancel("import")
			return tea.Quit
		}
	case "":
		m.push(selected.target)
	default:
		m.openForm(selected.action)
	}
	return nil
}

func (m *Model) ClearInput() {
	if m.jackController != nil {
		kid := m.abandonJack()
		if kid != "" {
			m.orphanKID = kid
		}
		if m.command != nil && m.command.Err == nil {
			m.command.Cancel("clear-input")
			if kid != "" {
				m.command.Err = ownercommand.SafeKIDError{KID: kid, Cancelled: true}
			}
		}
	}
	if m.form != nil {
		m.form.clear()
		m.form = nil
	}
}
func (m *Model) TakeOrphanKID() string { kid := m.orphanKID; m.orphanKID = ""; return kid }

func (m *Model) requestClose() tea.Cmd {
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
		m.abandonJack()
		m.message = "Pending MCP-JACK save abandoned."
		m.working, m.quitting = false, false
		return nil
	}
	if m.jackController != nil {
		m.abandonJack()
	}
	if m.form != nil {
		m.form.clear()
		m.form = nil
	}
	m.working, m.quitting = true, true
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(m.ctx, time.Minute)
		defer cancel()
		return closeMsg{err: m.backend.Close(ctx)}
	}
}

func safeCommandKID(kid string) string {
	if kid == "" || len(kid) > 128 {
		return ""
	}
	for _, r := range kid {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return ""
		}
	}
	return kid
}

func (m *Model) CommandResult() error {
	return m.command.Result()
}

func (m *Model) commandDone(message operationMsg) tea.Cmd {
	if message.err != nil {
		if isJackCommandAction(message.action) {
			m.command.Err = ownercommand.SafeKIDError{KID: message.kid}
			if safeCommandKID(message.kid) == "" {
				m.command.Err = ownercommand.ErrOperation
			}
			if errors.Is(message.err, ownerjackflow.ErrUncertain) || errors.Is(message.err, ownerjackflow.ErrAdminMismatch) || errors.Is(message.err, ownerjackflow.ErrResultVerification) || errors.Is(message.err, ownerjackflow.ErrBindingChanged) {
				m.command.Err = ownercommand.SafeKIDError{KID: message.kid}
			}
		} else {
			m.command.Err = ownercommand.ErrOperation
			var keyErr owneredit.KeyError
			if errors.As(message.err, &keyErr) {
				m.command.Err = fmt.Errorf("%w: %w", ownercommand.ErrOperation, keyErr)
			}
			var refused CredentialError
			if errors.As(message.err, &refused) {
				m.command.Err = fmt.Errorf("%w: %w", ownercommand.ErrOperation, refused)
			}
		}
		return tea.Quit
	}
	if message.notice != "" {
		m.notice = message.notice
	}
	if message.action == "import" {
		m.importDone(message.action, nil)
		if m.imp.Phase != ownerdb.ImportStaged {
			m.command.Err = ownercommand.ErrOperation
			return tea.Quit
		}
		return nil
	}
	if message.action == "command-finish" {
		m.command.Finished = true
		return tea.Quit
	}
	m.working = true
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(m.ctx, 5*time.Minute)
		defer cancel()
		err := m.backend.Flush(ctx)
		status, imported := m.backend.Status(), m.backend.ImportStatus()
		if err == nil && (status.Err != nil || status.Database.Err != nil || status.Database.Pending || status.Busy) {
			err = ownercommand.ErrOperation
		}
		if err == nil && (message.action == "import-confirm" || m.command.Request.Fields["Action"] == "resume-import") && imported.Phase != ownerdb.ImportComplete {
			err = ownercommand.ErrOperation
		}
		return operationMsg{action: "command-finish", err: err}
	}
}
