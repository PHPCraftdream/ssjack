// Package creds sets, imports, exports, lists and deletes every kind of
// credential of the owner database. The command line, the owner menu and the
// import tools of the model share it.
package creds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/PHPCraftdream/mcp-jack/userkey"
	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/jackcmd"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/internal/keyfile"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// Kinds of credentials.
const (
	SSH    = "ssh"    // account of an SSH server: a private key or a password
	Jack   = "jack"   // key of a remote mcp-jack server
	Secret = "secret" // a key and a value for {{KEY}}
	MCP    = "mcp"    // account of another remote MCP server
)

// Owner is an open owner database.
type Owner = jackcmd.Owner

// Ref names one credential. A secret has a name and an optional SSH server;
// everything else has a server and an account.
type Ref struct{ Kind, Server, Account, Name string }

func (r Ref) String() string {
	if r.Kind != Secret {
		return r.Kind + " " + r.Server + "/" + r.Account
	}
	if r.Server == "" {
		return "global secret " + r.Name
	}
	return "secret " + r.Name + " of server " + r.Server
}

type found struct {
	id       vault.CredentialID
	serverID string // also when the account does not exist
	exists   bool
	account  vault.AccountMetadata            // ssh
	mcp      mcpdirectory.AccountMetadata     // mcp and jack
	accounts int                              // of the SSH server
	secret   vault.SecretBinding              // secret
	binding  mcpdirectory.JackBindingMetadata // jack
}

// SecretID returns the id of a stored secret.
func SecretID(ctx context.Context, o Owner, ref Ref) (string, error) {
	state, _, err := jackcmd.State(ctx, o)
	if err != nil {
		return "", err
	}
	f, err := find(state, ref)
	if err == nil && (ref.Kind != Secret || !f.exists) {
		err = ErrMissing
	}
	return f.id.ID, err
}

func find(state vault.DirectoryMetadata, ref Ref) (found, error) {
	f := found{id: vault.CredentialID{Kind: ref.Kind}}
	switch ref.Kind {
	case SSH, Secret:
		for _, server := range state.Servers {
			if server.Name == ref.Server {
				f.serverID, f.accounts = server.ID, len(server.Accounts)
				for _, account := range server.Accounts {
					if account.Name == ref.Account {
						f.account, f.exists = account, true
					}
				}
			}
		}
		if ref.Kind == SSH {
			f.id.ServerID, f.id.Account = f.serverID, ref.Account
			return f, nil
		}
		if ref.Server != "" && f.serverID == "" {
			return f, errors.New("no such SSH server")
		}
		f.exists = false
		for id, secret := range state.Secrets {
			if secret.Name == ref.Name && secret.ServerID == f.serverID {
				f.id.ID, f.secret, f.exists = id, secret, true
			}
		}
	case Jack, MCP:
		for _, server := range state.RemoteMCP.Servers {
			if server.Name == ref.Server {
				f.serverID = server.ID
			}
		}
		for _, account := range state.RemoteMCP.Accounts {
			if account.ServerID == f.serverID && account.Name == ref.Account {
				f.id.ID, f.mcp, f.exists = account.ID, account, true
			}
		}
		if ref.Kind == Jack {
			f.exists = false
			for _, binding := range state.RemoteMCP.JackBindings {
				if f.id.ID != "" && binding.AccountID == f.id.ID {
					f.binding, f.exists = binding, true
				}
			}
		}
	default:
		return f, errors.New("unknown kind of credential")
	}
	return f, nil
}

var (
	ErrMissing = errors.New("no such credential")
	errExists  = errors.New("this credential exists already")
)

// admit checks existence against the wish to replace.
func admit(f found, replace bool) error {
	if f.exists && !replace {
		return errExists
	}
	if !f.exists && replace {
		return ErrMissing
	}
	return nil
}

// Check tells whether a credential can be added, or replaced.
func Check(ctx context.Context, o Owner, ref Ref, replace bool) error {
	state, _, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	f, err := find(state, ref)
	if err != nil {
		return err
	}
	return admit(f, replace)
}

// SSHInput describes an account. For an existing one, empty fields keep their
// value; Address and HostKey belong to a new server only.
type SSHInput struct {
	Login, Address, HostKey, Usage string
	KeyFile                        string // either this or Password
	Passphrase, Password           []byte
}

// PutSSH stores an account and returns the fingerprint of a new host key.
func PutSSH(ctx context.Context, o Owner, ref Ref, input SSHInput, replace bool) (string, error) {
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return "", err
	}
	f, err := find(state, ref)
	if err == nil {
		err = admit(f, replace)
	}
	if err != nil {
		return "", err
	}
	if f.exists {
		if input.Login == "" {
			input.Login = f.account.User
		}
		if input.Usage == "" {
			input.Usage = f.account.Usage
		}
	}
	if input.Usage == "" {
		input.Usage = "both"
	}
	kind, credential := "password", input.Password
	if input.KeyFile != "" {
		// The process that owns the database reads the file.
		path, err := filepath.Abs(input.KeyFile)
		if err != nil {
			return "", owneredit.ErrKeyUnreadable
		}
		kind, credential = "key", []byte(path)
	}
	identity := [][]byte{[]byte(ref.Account), []byte(input.Login), []byte(kind), credential, []byte(input.Usage)}
	change := owneredit.Change{Action: "add-account", ServerID: f.serverID, Fields: identity}
	fingerprint := ""
	switch {
	case f.exists:
		change.Action, change.Account = "edit-account", ref.Account
	case f.serverID == "":
		key, err := vault.ParseHostKey([]byte(input.HostKey))
		if err != nil {
			return "", errors.New("a new server needs its public host key line, such as ssh-ed25519 AAAA...")
		}
		fingerprint = ssh.FingerprintSHA256(key)
		change.Action = "add-server"
		change.Fields = append(append([][]byte{[]byte(ref.Server), []byte(input.Address)}, identity...), bytes.TrimSpace(ssh.MarshalAuthorizedKey(key)))
	}
	if f.serverID != "" && (input.Address != "" || input.HostKey != "") {
		return "", errors.New("this server is stored already: leave the address and the host key out")
	}
	if len(input.Passphrase) != 0 {
		change.Fields = append(change.Fields, input.Passphrase)
	}
	if err := dispatch(ctx, o, revision, change); err != nil {
		return "", err
	}
	return fingerprint, nil
}

// dispatch applies one directory change and waits until it is saved.
func dispatch(ctx context.Context, o Owner, revision uint64, change owneredit.Change) error {
	if _, err := owneredit.Dispatch(ownertui.AtRevision(o.Backend(), revision), change); err != nil {
		var reason owneredit.KeyError
		if errors.As(err, &reason) {
			return reason
		}
		return errors.New("the database refused the change: check the names and the other values")
	}
	return saved(ctx, o)
}

func saved(ctx context.Context, o Owner) error {
	if _, _, err := jackcmd.State(ctx, o); err != nil {
		return errors.New("the change may not be saved; look at the database before you repeat it")
	}
	return nil
}

// PutSecret stores a value under a key.
func PutSecret(ctx context.Context, o Owner, ref Ref, value []byte, replace bool) error {
	if vault.ValidateName(ref.Name) != nil {
		return errors.New("the key of a secret has 1 to 64 letters, digits, dots, dashes or underscores")
	}
	if err := vault.ValidateSecretValue(value); err != nil {
		return err
	}
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	f, err := find(state, ref)
	if err == nil {
		err = admit(f, replace)
	}
	if err != nil {
		return err
	}
	change := vault.OwnerChange{Action: "add", Name: ref.Name, ServerID: f.serverID, Value: value}
	if replace {
		change.Action, change.AliasID, change.PreviousReference = "update", f.id.ID, f.secret.Ref
	}
	return submit(ctx, o, revision, change)
}

func submit(ctx context.Context, o Owner, revision uint64, change vault.OwnerChange) error {
	if err := ownertui.AtRevision(o.Backend(), revision).Submit(change); err != nil {
		return errors.New("the database refused the change; it may be busy, or its 64 KiB are used up")
	}
	return saved(ctx, o)
}

// MCPInput describes an account of a remote MCP server without mcp-jack.
type MCPInput struct {
	URL, Auth, Login string // URL belongs to a new server only
	Value            []byte
}

func PutMCP(ctx context.Context, o Owner, ref Ref, input MCPInput, replace bool) error {
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	f, err := find(state, ref)
	if err == nil {
		err = admit(f, replace)
	}
	if err != nil {
		return err
	}
	if f.serverID == "" {
		if input.URL == "" {
			return errors.New("a new remote MCP server needs its https address")
		}
		if err := dispatch(ctx, o, revision, owneredit.Change{Action: "add-mcp-server", Fields: [][]byte{[]byte(ref.Server), []byte(input.URL)}}); err != nil {
			return err
		}
		if state, revision, err = jackcmd.State(ctx, o); err != nil {
			return err
		}
		if f, err = find(state, ref); err != nil {
			return err
		}
	} else if input.URL != "" {
		return errors.New("this server is stored already: leave the address out")
	}
	action, enabled := "add-mcp-account", "true"
	if replace {
		action, enabled = "edit-mcp-account", fmt.Sprint(f.mcp.Enabled)
		if input.Auth == "" {
			input.Auth = f.mcp.Authentication
		}
		if input.Login == "" && input.Auth == f.mcp.Authentication {
			input.Login = f.mcp.Username
		}
	}
	return dispatch(ctx, o, revision, owneredit.Change{Action: action, ServerID: f.serverID, Account: f.id.ID,
		Fields: [][]byte{[]byte(ref.Account), []byte(enabled), []byte(input.Auth), []byte(input.Login), []byte("replace"), input.Value}})
}

// Delete removes one credential. The last account of an SSH server takes the
// server with it.
func Delete(ctx context.Context, o Owner, ref Ref) error {
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	f, err := find(state, ref)
	if err != nil {
		return err
	}
	if !f.exists {
		return ErrMissing
	}
	confirmed := [][]byte{[]byte("REMOVE")}
	switch ref.Kind {
	case SSH:
		for _, binding := range state.RemoteMCP.JackBindings {
			if binding.SSHServerID == f.serverID && binding.SSHAccount == ref.Account {
				return errTunnel
			}
		}
		if f.accounts > 1 {
			return dispatch(ctx, o, revision, owneredit.Change{Action: "remove-account", ServerID: f.serverID, Account: ref.Account, Fields: confirmed})
		}
		return DeleteServer(ctx, o, ref.Server)
	case Secret:
		return submit(ctx, o, revision, vault.OwnerChange{Action: "remove", AliasID: f.id.ID, Name: f.secret.Name, ServerID: f.secret.ServerID, PreviousReference: f.secret.Ref})
	case MCP:
		for _, binding := range state.RemoteMCP.JackBindings {
			if binding.AccountID == f.id.ID {
				return errors.New("this account holds an mcp-jack key; delete it with the kind jack")
			}
		}
	case Jack:
		token, err := mcpdirectory.ParseBindingToken(f.binding.Token)
		if err != nil {
			return ErrMissing
		}
		backend, ok := ownertui.AtRevision(o.Backend(), revision).(interface {
			RemoveMCPJackBinding(string, mcpdirectory.BindingToken) error
		})
		if !ok || backend.RemoveMCPJackBinding(f.id.ID, token) != nil {
			return errors.New("the database refused the change")
		}
		if state, revision, err = jackcmd.State(ctx, o); err != nil {
			return saved(ctx, o)
		}
	}
	// The account entry has no use without its credential.
	return dispatch(ctx, o, revision, owneredit.Change{Action: "remove-mcp-account", ServerID: f.serverID, Account: f.id.ID, Fields: confirmed})
}

// DeleteServer removes an SSH server with all its accounts.
func DeleteServer(ctx context.Context, o Owner, name string) error {
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	for _, server := range state.Servers {
		if server.Name != name {
			continue
		}
		for _, binding := range state.RemoteMCP.JackBindings {
			if binding.SSHServerID == server.ID {
				return errTunnel
			}
		}
		for _, secret := range state.Secrets {
			if secret.ServerID == server.ID {
				return errors.New("the server has secrets of its own; delete them first")
			}
		}
		return dispatch(ctx, o, revision, owneredit.Change{Action: "remove-server", ServerID: server.ID, Fields: [][]byte{[]byte("REMOVE")}})
	}
	return ErrMissing
}

var errTunnel = errors.New("an mcp-jack connection uses this SSH account as its tunnel; delete that key first")

// Export writes one credential to a new private file. With a passphrase an SSH
// key is written encrypted; everything else is plain text.
func Export(ctx context.Context, o Owner, ref Ref, path string, passphrase []byte) error {
	state, revision, err := jackcmd.State(ctx, o)
	if err != nil {
		return err
	}
	f, err := find(state, ref)
	if err != nil {
		return err
	}
	if !f.exists {
		return ErrMissing
	}
	if ref.Kind == Secret && f.secret.Ref != "" {
		return errors.New("this secret has no value: it was in the removed application store; set it again")
	}
	exported, err := o.ExportCredentialAt(ctx, revision, f.id)
	if err != nil {
		return errors.New("the credential has no value or the database changed")
	}
	defer clear(exported.Value)
	data := exported.Value
	if len(passphrase) != 0 {
		if exported.Form != "key" {
			return errors.New("only an SSH key can be exported with a passphrase")
		}
		if data, err = keyfile.ExportSSH(exported.Value, passphrase); err != nil {
			return errors.New("the SSH key cannot be encrypted with this passphrase")
		}
	}
	if ref.Kind == Jack {
		// The SDK writes the credential file of exactly this seed.
		issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: exported.Jack.Endpoint(), Aud: exported.Jack.Audience,
			ServerPublicKey: exported.Jack.ServerKey, ServerKID: exported.Jack.ServerKID}, bytes.NewReader(exported.Value))
		if err != nil {
			return errors.New("the key cannot be written as a client credential")
		}
		data = issued.CredentialBytes()
		defer clear(data)
	}
	if err := keys.WriteNewFile(path, data, 0o600); err != nil {
		return errors.New("the file exists already or cannot be written")
	}
	return nil
}

// ReadValue reads one value from a text file; one line break at the end is not
// part of it. Errors never contain any of the value.
func ReadValue(option, path string, limit int64) ([]byte, error) {
	unreadable := errors.New(option + ": not a readable regular file")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, unreadable
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, unreadable
	}
	defer file.Close()
	data, err := keys.ReadBounded(file, limit)
	if err != nil {
		return nil, errors.New(option + ": the file is too large or cannot be read")
	}
	value := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(value) == 0 || !utf8.Valid(value) {
		clear(data)
		return nil, errors.New(option + ": want a text file that is not empty")
	}
	return value, nil
}
