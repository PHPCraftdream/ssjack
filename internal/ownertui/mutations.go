package ownertui

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerjackflow"
	"github.com/PHPCraftdream/ssjack/internal/ownermcp"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

var errForm = errors.New("invalid owner form")

func readOwnerSnapshot(b Backend) (vault.DirectoryMetadata, ownerdb.Status, ownerdb.ImportStatus, error) {
	if atomic, ok := b.(interface {
		OwnerSnapshot() (vault.DirectoryMetadata, ownerdb.Status, ownerdb.ImportStatus, error)
	}); ok {
		return atomic.OwnerSnapshot()
	}
	metadata, err := b.Metadata()
	if err != nil {
		return metadata, ownerdb.Status{}, ownerdb.ImportStatus{}, err
	}
	return metadata, b.Status(), b.ImportStatus(), nil
}

func (m *Model) prepareExportForm(f *form) error {
	selection := vault.ExportSelection{Servers: make(map[string][]string)}
	accountCount := 0
	switch f.origin.screen {
	case databaseScreen:
		selection.GlobalSecrets = true
		for _, server := range m.metadata.Servers {
			for _, account := range server.Accounts {
				selection.Servers[server.ID] = append(selection.Servers[server.ID], account.Name)
				accountCount++
			}
		}
		f.scopeLabel = "All " + strconv.Itoa(len(selection.Servers)) + " servers / " + strconv.Itoa(accountCount) + " accounts; global and server secrets."
	case serverScreen, accountScreen:
		for _, server := range m.metadata.Servers {
			if server.ID != f.origin.server {
				continue
			}
			for _, account := range server.Accounts {
				if f.origin.account == "" || account.Name == f.origin.account {
					selection.Servers[server.ID] = append(selection.Servers[server.ID], account.Name)
				}
			}
			accountCount = len(selection.Servers[server.ID])
			f.scopeLabel = "Server " + escaped(server.Name) + " / " + strconv.Itoa(accountCount) + " selected accounts; all server-local secrets, no global fallback."
		}
		if accountCount == 0 {
			return errForm
		}
	case mcpDirectoryScreen, mcpServerScreen, mcpAccountScreen:
		f.scopeLabel = "Explicit MCP accounts only; none selected by default. Choose IDs from this displayed metadata snapshot."
		if f.origin.screen == mcpServerScreen || f.origin.screen == mcpAccountScreen {
			f.scopeLabel += "\nSelection may include other displayed MCP accounts across servers."
		}
	case secretsScreen:
		if f.origin.server != "" {
			return errForm
		}
		selection.GlobalSecrets = true
		f.scopeLabel = "Global secret values only; no SSH credentials or server-local secrets."
	default:
		return errForm
	}
	if len(selection.Servers) > 64 || accountCount > 64 {
		return errForm
	}
	f.exportScope = &selection
	f.exportMCPMetadata = cloneExportMCPMetadata(m.metadata.RemoteMCP)
	f.scopeLabel += "\nAvailable MCP accounts (stable account ID | name | auth | endpoint | enabled):" + mcpAccountChoices(f.exportMCPMetadata)
	if len(selection.Servers) == 0 && !selection.GlobalSecrets {
		f.scopeLabel += "\nSelect at least one SSH account, global-secret scope or MCP account."
	}
	f.scopeLabel += "\nWARNING: plaintext exposes selected private keys, passwords and application values."
	f.scopeLabel += "\n" + archivePasswordWarning
	f.fields = []field{
		input("Destination", "A new private ZIP file; no overwrite or plaintext staging.", 4096, false, ""),
		input("Format", "encrypted (default), or plaintext after the disclosure warning.", 16, false, "encrypted"),
		input("Confirmation", "For plaintext only, type EXPORT PLAINTEXT. Leave empty for encrypted export.", 32, false, ""),
		input("MCP accounts", "Optional, explicit comma-separated stable account IDs from the list above; blank excludes MCP.", 4095, false, ""),
	}
	return nil
}

const archivePasswordWarning = "WARNING: an encrypted archive opens with this whole database's current password; giving the archive to another person means giving them that password."

func cloneExportMCPMetadata(metadata mcpdirectory.Metadata) mcpdirectory.Metadata {
	out := mcpdirectory.Metadata{}
	out.Servers = append([]mcpdirectory.ServerMetadata(nil), metadata.Servers...)
	out.Accounts = append([]mcpdirectory.AccountMetadata(nil), metadata.Accounts...)
	return out
}

func mcpAccountChoices(metadata mcpdirectory.Metadata) string {
	var out strings.Builder
	servers := make(map[string]mcpdirectory.ServerMetadata, len(metadata.Servers))
	for _, server := range metadata.Servers {
		servers[server.ID] = server
	}
	for _, account := range metadata.Accounts {
		server, ok := servers[account.ServerID]
		if !ok {
			continue
		}
		out.WriteString("\n  " + escaped(account.ID) + " | " + escaped(server.Name) + "/" + escaped(account.Name) + " | " + escaped(account.Authentication) + " | " + escaped(server.URL) + " | server=" + strconv.FormatBool(server.Enabled) + ", account=" + strconv.FormatBool(account.Enabled))
	}
	return out.String()
}

func explicitMCPBindings(value string, metadata mcpdirectory.Metadata) ([]mcpdirectory.Binding, error) {
	if value == "" {
		return nil, nil
	}
	ids := strings.Split(value, ",")
	if len(ids) > mcpdirectory.MaxAccounts || strings.Join(ids, ",") != value {
		return nil, errForm
	}
	servers := make(map[string]mcpdirectory.ServerMetadata, len(metadata.Servers))
	for _, server := range metadata.Servers {
		servers[server.ID] = server
	}
	accounts := make(map[string]mcpdirectory.AccountMetadata, len(metadata.Accounts))
	for _, account := range metadata.Accounts {
		accounts[account.ID] = account
	}
	result := make([]mcpdirectory.Binding, 0, len(ids))
	seen, serverIDs := make(map[string]bool), make(map[string]bool)
	for _, id := range ids {
		account, ok := accounts[id]
		server, serverOK := servers[account.ServerID]
		if !ok || !serverOK || id == "" || seen[id] || server.Revision == 0 || account.Revision == 0 {
			return nil, errForm
		}
		seen[id], serverIDs[account.ServerID] = true, true
		result = append(result, mcpdirectory.Binding{ServerID: account.ServerID, AccountID: id, ServerRevision: server.Revision, AccountRevision: account.Revision})
	}
	if len(serverIDs) > mcpdirectory.MaxServers {
		return nil, errForm
	}
	return result, nil
}

func (m *Model) performExport(f *form) error {
	if f.exportScope == nil || f.exportScopeInvalid {
		return errForm
	}
	format, confirmation := string(f.fields[1].value), string(f.fields[2].value)
	if (format != "encrypted" && format != "plaintext") || (format == "encrypted" && confirmation != "") || (format == "plaintext" && confirmation != "EXPORT PLAINTEXT") {
		return errForm
	}
	ctx, cancel := context.WithTimeout(m.ctx, time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	request := ownerdb.ExportRequest{Selection: *f.exportScope, Destination: string(f.fields[0].value), PlaintextConfirmation: confirmation}
	bindings, err := explicitMCPBindings(string(f.fields[3].value), f.exportMCPMetadata)
	if err != nil || (f.origin.screen >= mcpDirectoryScreen && f.origin.screen <= mcpAccountScreen && len(bindings) == 0) {
		return errForm
	}
	request.Selection.RemoteMCP = bindings
	if err := m.backend.Export(request); err != nil {
		return err
	}
	return m.backend.Flush(ctx)
}

// performPending dispatches one explicit owner decision; there is no automatic replay.
func (m *Model) performPending(action string) error {
	switch action {
	case "retry-db":
		return m.backend.RetryDatabase()
	case "reconcile":
		return m.backend.Reconcile()
	case "resume-draft":
		return m.backend.ResumeDraft()
	case "cancel-draft":
		return m.backend.CancelDraft()
	case "resume-import":
		return m.backend.ResumeImport()
	case "abort-import":
		return m.backend.AbortImport()
	}
	return errForm
}

func directoryChange(f *form) owneredit.Change {
	change := owneredit.Change{Action: f.action, ServerID: f.origin.server, Account: f.origin.account}
	for i, field := range f.fields {
		// An unused key passphrase stays off the wire.
		if field.label == passphraseLabel && (len(field.value) == 0 || f.hidden(i)) {
			continue
		}
		change.Fields = append(change.Fields, field.value)
	}
	return change
}
func editDirectory(v *vault.Vault, f *form) error { return owneredit.Apply(v, directoryChange(f)) }
func editServer(v *vault.Vault, id, address, replacement string) error {
	return owneredit.Server(v, id, address, replacement)
}

func (m *Model) submitSecret(f *form) error {
	change := vault.OwnerChange{Action: "add", Name: string(f.fields[0].value), ServerID: f.origin.server, MediaType: "text/plain"}
	if f.action != "add-secret" {
		metadata, err := m.backend.Metadata()
		if err != nil {
			return err
		}
		alias, exists := metadata.Secrets[f.origin.secret]
		if !exists || alias.ServerID != f.origin.server {
			return errForm
		}
		change.AliasID, change.PreviousReference = f.origin.secret, alias.Ref
		change.Action = "update"
		if f.action == "remove-secret" {
			if string(f.fields[0].value) != "REMOVE" {
				return errForm
			}
			change.Action, change.Name = "remove", alias.Name
		}
	}
	if change.Action != "remove" {
		change.Value = f.fields[1].value
	}
	return m.backend.Submit(change)
}

func mcpItems(at location, metadata vault.DirectoryMetadata) []item {
	scope := map[screen]string{mcpDirectoryScreen: "mcp-directory", mcpServerScreen: "mcp-server", mcpAccountScreen: "mcp-account"}[at.screen]
	screens := map[string]screen{"mcp-directory": mcpDirectoryScreen, "mcp-server": mcpServerScreen, "mcp-account": mcpAccountScreen}
	var result []item
	for _, entry := range ownermcp.Items(scope, at.server, at.account, metadata.RemoteMCP) {
		result = append(result, item{label: entry.Label, action: entry.Action, target: location{screen: screens[entry.Scope], server: entry.ServerID, account: entry.AccountID}})
	}
	return result
}

func (m *Model) applyForm() tea.Cmd {
	f := m.form
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
		m.message = "MCP-JACK save is pending; press R to retry saving only or A to abandon."
		return nil
	}
	if f.action == "add-jack-binding" || f.action == "replace-jack-binding" {
		if err := m.prepareJackConfirmation(f); err != nil {
			for i := range f.fields {
				clear(f.fields[i].value)
			}
			m.message = jackMessage(err, ownerjackflow.Kid(err))
			return nil
		}
		m.message = "Review the binding details, then confirm enrollment."
		return nil
	}
	if f.action == "confirm-jack-binding" {
		if !f.jackHasToken && !f.jackToken.IsZero() {
			m.message = jackMessage(ownerjackflow.ErrFlow, "")
			return nil
		}
		confirmation := "ENROLL"
		if f.jackHasToken && !f.jackToken.IsZero() {
			confirmation = "REPLACE"
		}
		if len(f.fields) != 1 || string(f.fields[0].value) != confirmation || m.jackController == nil {
			m.message = jackMessage(ownerjackflow.ErrFlow, "")
			return nil
		}
	}
	if f.action == "remove-jack-binding" && (len(f.fields) != 1 || string(f.fields[0].value) != "REMOVE" || m.jackController == nil || m.jackController.Status() != ownerjackflow.StateStaged) {
		m.message = jackMessage(ownerjackflow.ErrFlow, "")
		return nil
	}
	m.epoch++
	operation := *m
	operation.notice = ""
	m.form = nil
	m.back()
	m.working = true
	operation.backend = scopeBackend(m.backend, f.revision, f.planID)
	return func() tea.Msg {
		defer f.clear()
		err := operation.perform(f)
		kid := ""
		if operation.jackController != nil {
			kid = operation.jackController.KID()
		}
		if kid == "" {
			kid = ownerjackflow.Kid(err)
		}
		return operationMsg{err: err, action: f.action, kid: kid, notice: operation.notice}
	}
}

// CredentialRequest is one confirmed credential action of the menu, with the
// names of the selected entries.
type CredentialRequest struct {
	Revision                        uint64 // the state the owner has seen
	Action, Server, Account, Secret string
	Values                          map[string]string // form values by label, without secrets
}

// CredentialTools does the credential actions that the menu shares with the
// command line.
type CredentialTools interface {
	Credential(context.Context, CredentialRequest) (notice string, err error)
}

// CredentialError is a reason without any stored value; the menu shows it.
type CredentialError string

func (e CredentialError) Error() string { return string(e) }

func (m *Model) SetCredentialTools(tools CredentialTools) { m.credentials = tools }

func (m *Model) performCredential(f *form) error {
	if m.credentials == nil {
		return errForm
	}
	request := CredentialRequest{Revision: f.revision, Action: f.action, Values: make(map[string]string)}
	for i := range f.fields {
		request.Values[f.fields[i].label] = string(f.fields[i].value)
	}
	wanted := ""
	switch {
	case strings.HasPrefix(f.action, "remove-"):
		wanted = "REMOVE"
	case strings.HasPrefix(f.action, "export-"):
		wanted = "EXPORT PLAINTEXT"
	}
	if request.Values["Confirmation"] != wanted {
		return CredentialError("type " + wanted + " to confirm")
	}
	switch f.action {
	case "export-jack-key", "export-mcp-credential":
		for _, server := range m.metadata.RemoteMCP.Servers {
			if server.ID == f.origin.server {
				request.Server = server.Name
			}
		}
		if account, ok := m.jackBindingAccount(f.origin.account); ok {
			request.Account = account.Name
		}
	default:
		for _, server := range m.metadata.Servers {
			if server.ID == f.origin.server {
				request.Server = server.Name
			}
		}
		request.Account = f.origin.account
	}
	request.Secret = m.metadata.Secrets[f.origin.secret].Name
	notice, err := m.credentials.Credential(m.ctx, request)
	m.notice = notice
	return err
}

// AtRevision binds the next change to the revision its caller has read.
func AtRevision(b Backend, revision uint64) Backend { return scopeBackend(b, revision, 0) }

func scopeBackend(b Backend, revision, plan uint64) Backend {
	if scoped, ok := b.(interface{ AtImportPlan(uint64, uint64) Backend }); ok {
		return scoped.AtImportPlan(revision, plan)
	}
	if scoped, ok := b.(interface{ AtRevision(uint64) Backend }); ok {
		return scoped.AtRevision(revision)
	}
	return b
}

// Connection pins one owner-selected SSH account and its displayed revision.
type Connection struct {
	ServerID, Account string
	Revision          uint64
}
