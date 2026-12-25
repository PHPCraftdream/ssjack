package jackcmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerjackflow"
	"github.com/PHPCraftdream/ssjack/internal/ownermcp"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// placeholderURL fills the HTTPS endpoint an MCP server entry must have. A
// signed binding never uses it, and .invalid never resolves.
const placeholderURL = "https://mcp-jack.invalid/"

var errOpenHTTP = errors.New("http to another computer needs the encryption mode required; with https any mode works")

// directory is one saved revision of the owner's metadata.
type directory struct {
	vault.DirectoryMetadata
	revision uint64
}

func (s *session) read() (directory, error) {
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	backend := s.owner.Backend()
	if err := backend.Flush(ctx); err != nil {
		return directory{}, errors.New("the database could not be saved")
	}
	metadata, err := backend.Metadata()
	status := backend.Status()
	if err != nil || status.Err != nil || status.Busy || status.Database.Err != nil || status.Database.Pending ||
		status.Database.SavedRevision != status.Database.Revision {
		return directory{}, errors.New("the database is busy or has a pending change; see ssjack owner pending")
	}
	return directory{metadata, status.Database.Revision}, nil
}

func (d directory) account(server, account string) (mcpdirectory.AccountMetadata, error) {
	_, id, err := ownermcp.Select(d.RemoteMCP, server, account, true)
	if err != nil {
		return mcpdirectory.AccountMetadata{}, errors.New("no such remote MCP server and account; add them with ssjack owner, or use --create")
	}
	for _, a := range d.RemoteMCP.Accounts {
		if a.ID == id {
			return a, nil
		}
	}
	return mcpdirectory.AccountMetadata{}, mcpdirectory.ErrMissing
}

func (d directory) binding(accountID string) (mcpdirectory.JackBindingMetadata, bool) {
	for _, b := range d.RemoteMCP.JackBindings {
		if b.AccountID == accountID {
			return b, true
		}
	}
	return mcpdirectory.JackBindingMetadata{}, false
}

// ssh resolves names to one account that agents may use, as the binding is
// opened by the keeper for the model.
func (d directory) ssh(server, account string) (string, error) {
	id := ""
	for _, s := range d.Servers {
		for _, a := range s.Accounts {
			if s.Name == server && a.Name == account && (a.Usage == "" || a.Usage == "agent" || a.Usage == "both") {
				if id != "" {
					return "", errors.New("--ssh-server: the name is not unique")
				}
				id = s.ID
			}
		}
	}
	if id == "" {
		return "", errors.New("--ssh-server/--ssh-account: no such SSH account for agents")
	}
	return id, nil
}

// store saves a new key for the selected account: enrolled with an invite,
// imported from a file, or generated for a later registration.
func (s *session) store() (failure error) {
	defer func() {
		if failure != nil {
			s.dropCreated()
		}
	}()
	replace := s.has("replace")
	var imported importedKey
	var invite []byte
	var public *newFile
	var err error
	switch s.command {
	case "import":
		imported, err = importKey(s.values["key-file"])
		defer func() { clear(imported.seed) }()
	case "enroll":
		invite, err = readFile("invite-file", s.values["invite-file"])
		defer clear(invite)
		invite = bytes.TrimSpace(invite)
	case "keygen":
		if public, err = createFile("public-file", s.values["public-file"]); err == nil {
			defer public.close()
		}
	}
	if err != nil {
		return err
	}
	state, err := s.read()
	if err != nil {
		return err
	}
	binding, err := s.settings(state, imported)
	if err != nil {
		return err
	}
	account, state, err := s.target(state)
	if err != nil {
		return err
	}
	old, bound := state.binding(account.ID)
	if bound != replace {
		if bound {
			return errors.New("this account already has an mcp-jack key; use --replace")
		}
		return errors.New("--replace: this account has no mcp-jack key")
	}
	var token mcpdirectory.BindingToken
	if replace {
		if token, err = mcpdirectory.ParseBindingToken(old.Token); err != nil {
			return err
		}
	}
	binding.ServerID, binding.AccountName, binding.Era, binding.Generation = account.ServerID, account.Name, "legacy", make([]byte, 16)
	if _, err := rand.Read(binding.Generation); err != nil {
		return err
	}
	defer func() { binding.Clear() }()
	result := map[string]any{"server_kid": binding.ServerKID}
	switch s.command {
	case "enroll":
		enrolled, err := ownerjackflow.Enroll(s.ctx, s.owner.JackProvider(state.revision), ownerjackflow.EnrollerFunc(ownerjack.Enroll), ownerjackflow.Config{
			AccountID: account.ID, AccountName: account.Name, ServerID: account.ServerID, SSHServerID: binding.SSHServerID, SSHAccount: binding.SSHAccount,
			Audience: binding.Audience, Port: binding.Port, URL: binding.URL, Encryption: binding.Encryption, ExpectedAdmin: s.flag("admin"), Token: token, Replace: replace,
			Invite: bytes.Clone(invite), ServerKey: bytes.Clone(binding.ServerKey),
		})
		if err != nil {
			return enrollmentError(err)
		}
		binding.Clear()
		binding = enrolled.TakeBinding()
		result["name"], result["admin"] = account.Name, s.flag("admin")
	case "import":
		binding.Seed = bytes.Clone(imported.seed)
	case "keygen":
		if binding.Seed, _, err = ownerjack.NewSeed(); err != nil {
			return err
		}
	}
	signer, err := newSigner(&binding)
	if err != nil {
		return err
	}
	defer signer.Close()
	result["kid"] = binding.UserKID
	if s.command == "import" && !s.has("no-check") {
		server, err := ownerjack.Connect(s.ctx, s.owner.JackProvider(state.revision), binding, signer)
		if err != nil {
			return err
		}
		who, err := server.WhoAmI(s.ctx)
		server.Close()
		if err != nil {
			return fmt.Errorf("the key was not saved: %w", server.Explain(err))
		}
		result["name"], result["admin"] = who.Name, who.Admin
	}
	if err := s.save(account.ID, token, binding); err != nil {
		if s.command == "enroll" {
			return ownercommand.SafeKIDError{KID: binding.UserKID}
		}
		return err
	}
	if s.command == "keygen" {
		envelope, err := publicEnvelope(signer)
		if err == nil {
			err = public.finish(envelope)
		}
		if err != nil {
			return errors.New("the key is saved, but --public-file was not written; use jack public")
		}
	}
	if s.command == "import" {
		fmt.Fprintln(s.notes, "The key file is unencrypted and stays on disk; delete it when you no longer need it.")
	}
	return s.print(result)
}

// newSigner completes the key id of the binding and checks all its members.
func newSigner(binding *mcpdirectory.JackBinding) (*mcpdirectory.JackSigner, error) {
	binding.UserKID = mcpdirectory.UserKeyID(binding.Seed)
	signer, err := mcpdirectory.NewJackSigner(*binding)
	if err != nil {
		return nil, errors.New("the connection settings are invalid")
	}
	return signer, nil
}

func enrollmentError(err error) error {
	switch kid := ownerjackflow.Kid(err); {
	case errors.Is(err, ownerjackflow.ErrDefinite):
		return errors.New("the enrollment was not sent; check the invite file and the address")
	case kid != "":
		return fmt.Errorf("%w; the key was not saved. Look for the key %s on the server and revoke it", err, kid)
	}
	return err
}

// settings builds the connection from the options, then from the credential
// file, then, with --replace, from the current binding.
func (s *session) settings(state directory, imported importedKey) (mcpdirectory.JackBinding, error) {
	var b mcpdirectory.JackBinding
	if s.has("replace") {
		signer, _, err := s.signer()
		if err != nil {
			return b, err
		}
		b = signer.Binding()
		signer.Close()
		b.Revision = 0
	}
	direct, tunneled := s.has("url"), s.has("ssh-server") || s.has("ssh-account") || s.has("port")
	if direct && tunneled {
		return b, errors.New("--url connects directly; --ssh-server, --ssh-account and --port connect through SSH")
	}
	if len(imported.serverKey) != 0 {
		if s.has("server-public") || s.has("audience") || s.has("port") || direct {
			return b, errors.New("a credential file already contains --server-public, --audience and the address")
		}
		b.ServerKey, b.Audience = imported.serverKey, imported.audience
		if tunneled {
			port, err := gatewayPort(imported.url)
			if err != nil {
				return b, err
			}
			b.URL, b.Port = "", port
		} else {
			s.values["url"], direct = imported.url, true
		}
	}
	if direct {
		b.URL, b.Port, b.SSHServerID, b.SSHAccount = s.values["url"], 0, "", ""
		if !mcpdirectory.ValidJackURL(b.URL) {
			return b, errors.New("--url: want http://HOST[:PORT]/PATH or https://HOST[:PORT]/PATH")
		}
	} else if tunneled {
		b.URL = ""
	}
	if s.has("server-public") {
		key, err := serverPublic(s.values["server-public"])
		if err != nil {
			return b, err
		}
		b.ServerKey = key
	}
	if s.has("audience") {
		b.Audience = s.values["audience"]
	}
	if s.has("port") {
		b.Port = int(s.number("port"))
	}
	if s.has("encryption") {
		mode, err := mcpdirectory.ParseEncryption(s.values["encryption"])
		if err != nil {
			return b, ErrArguments
		}
		b.Encryption = mode
	}
	if mcpdirectory.NeedsEncryption(b.URL) {
		if s.has("encryption") && b.Encryption != "required" {
			return b, errOpenHTTP
		}
		b.Encryption = "required"
	}
	if s.has("ssh-server") != s.has("ssh-account") {
		return b, errors.New("--ssh-server and --ssh-account belong together")
	}
	if s.has("ssh-server") {
		id, err := state.ssh(s.values["ssh-server"], s.values["ssh-account"])
		if err != nil {
			return b, err
		}
		b.SSHServerID, b.SSHAccount = id, s.values["ssh-account"]
	}
	if len(b.ServerKey) == 0 || b.Audience == "" || !b.Direct() && (b.Port == 0 || b.SSHServerID == "") {
		return b, errors.New("--audience, --server-public and the address are required: --url, or --ssh-server, --ssh-account and --port")
	}
	b.ServerKID = ownerjack.BindingFingerprint(b.ServerKey)
	return b, nil
}

// target returns the account the key is stored for; --create adds a missing
// server or account entry.
func (s *session) target(state directory) (mcpdirectory.AccountMetadata, directory, error) {
	created := false
	if s.has("create") {
		serverID, _, err := ownermcp.Select(state.RemoteMCP, s.server, "", false)
		if err != nil {
			if state, err = s.edit(state, owneredit.Change{Action: "add-mcp-server", Fields: [][]byte{[]byte(s.server), []byte(placeholderURL + s.server)}}); err != nil {
				return mcpdirectory.AccountMetadata{}, state, err
			}
			if serverID, _, err = ownermcp.Select(state.RemoteMCP, s.server, "", false); err != nil {
				return mcpdirectory.AccountMetadata{}, state, err
			}
			s.createdServer = serverID
		}
		if _, err := state.account(s.server, s.account); err != nil {
			change := owneredit.Change{Action: "add-mcp-account", ServerID: serverID,
				Fields: [][]byte{[]byte(s.account), []byte("true"), []byte("none"), nil, []byte("clear"), nil}}
			if state, err = s.edit(state, change); err != nil {
				return mcpdirectory.AccountMetadata{}, state, err
			}
			created = true
		}
	}
	account, err := state.account(s.server, s.account)
	if created {
		s.createdAccount = account
	}
	return account, state, err
}

// dropCreated removes the entries of a failed --create: without a key they
// would only be a useless choice in the connection selector. Entries that got
// a key or another account meanwhile stay.
func (s *session) dropCreated() {
	if s.createdAccount.ID == "" && s.createdServer == "" {
		return
	}
	state, err := s.read()
	if err != nil {
		return
	}
	confirmed := [][]byte{[]byte("REMOVE")}
	if s.createdAccount.ID != "" {
		if _, bound := state.binding(s.createdAccount.ID); bound {
			return
		}
		if state, err = s.edit(state, owneredit.Change{Action: "remove-mcp-account", ServerID: s.createdAccount.ServerID, Account: s.createdAccount.ID, Fields: confirmed}); err != nil {
			return
		}
	}
	for _, account := range state.RemoteMCP.Accounts {
		if account.ServerID == s.createdServer {
			return
		}
	}
	if s.createdServer != "" {
		_, _ = s.edit(state, owneredit.Change{Action: "remove-mcp-server", ServerID: s.createdServer, Fields: confirmed})
	}
}

func (s *session) edit(state directory, change owneredit.Change) (directory, error) {
	if _, err := owneredit.Dispatch(ownertui.AtRevision(s.owner.Backend(), state.revision), change); err != nil {
		return state, errors.New("--create: the server or account entry could not be added")
	}
	return s.read()
}

// save stores the binding and proves that it is on disk. An attempt with an
// unclear outcome is followed by a look at the database, never repeated blindly.
func (s *session) save(accountID string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	const attempts = 3
	for attempt := range attempts + 1 { // the last pass only looks
		state, err := s.read()
		if err != nil {
			continue
		}
		current, bound := state.binding(accountID)
		if bound && current.UserKID == binding.UserKID && current.ServerKID == binding.ServerKID && current.Audience == binding.Audience &&
			current.Port == binding.Port && current.URL == binding.URL && current.Encryption == binding.Encryption && current.SSHServerID == binding.SSHServerID && current.SSHAccount == binding.SSHAccount {
			return nil
		}
		if bound != !token.IsZero() || bound && current.Token != token.Encode() {
			return errors.New("the mcp-jack key of this account was changed by someone else; nothing was saved")
		}
		if attempt == attempts {
			break
		}
		backend := ownertui.AtRevision(s.owner.Backend(), state.revision).(interface {
			AddMCPJackBinding(string, mcpdirectory.JackBinding) error
			ReplaceMCPJackBinding(string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) error
		})
		if bound {
			_ = backend.ReplaceMCPJackBinding(accountID, token, binding)
		} else {
			_ = backend.AddMCPJackBinding(accountID, binding)
		}
	}
	return errors.New("the mcp-jack key could not be saved in the database")
}
