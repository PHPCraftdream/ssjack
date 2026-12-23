// Package credimport adds credentials to the open owner database on request of
// the model. It only adds: nothing is replaced, removed, shown or used in the
// running session.
package credimport

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/jackcmd"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/internal/broker"
	"github.com/PHPCraftdream/ssjack/internal/credentialimport"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerbackend"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

const (
	maxPassword = 4 << 10
	maxSecret   = 16 << 10         // as in the owner forms
	budget      = 30 * time.Second // shorter than the wait of the bridge
)

// managerOwner gives the import commands the database of the running keeper.
type managerOwner struct{ *ownerdb.Manager }

func (o managerOwner) Backend() ownertui.Backend { return ownerbackend.New(o.Manager) }
func (o managerOwner) JackProvider(revision uint64) ownerjack.SSHProvider {
	return ownerjack.LocalProvider{Manager: o.Manager, Revision: revision}
}
func (o managerOwner) JackSignerAt(_ context.Context, revision uint64, accountID string) (*mcpdirectory.JackSigner, error) {
	return o.MCPJackSignerAt(revision, accountID)
}

type Importer struct {
	mu    sync.Mutex
	owner jackcmd.Owner
}

func New(manager *ownerdb.Manager) *Importer { return NewFor(managerOwner{manager}) }

// NewFor serves another kind of open database.
func NewFor(owner jackcmd.Owner) *Importer { return &Importer{owner: owner} }

// Handle serves the import operations of the keeper.
func (i *Importer) Handle(ctx context.Context, request wire.Request) (wire.Reply, bool) {
	var run func(context.Context) (credentialimport.Output, error)
	switch request.Operation {
	case credentialimport.OpJack:
		run = decoded(request, i.jack)
	case credentialimport.OpSSH:
		run = decoded(request, i.ssh)
	case credentialimport.OpSecret:
		run = decoded(request, i.secret)
	default:
		return wire.Reply{}, false
	}
	if i == nil {
		return broker.Result(nil, errors.New("credential import is not enabled for this session")), true
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	output, err := run(ctx)
	return broker.Result(output, err), true
}

func decoded[In any](request wire.Request, run func(context.Context, In) (credentialimport.Output, error)) func(context.Context) (credentialimport.Output, error) {
	return func(ctx context.Context) (credentialimport.Output, error) {
		var input In
		if wire.Decode(request.Data, &input) != nil {
			return credentialimport.Output{}, errors.New("invalid operation arguments")
		}
		return run(ctx, input)
	}
}

func (i *Importer) jack(ctx context.Context, input credentialimport.JackInput) (credentialimport.Output, error) {
	options := map[string]string{"key-file": input.KeyFile, "url": input.URL, "ssh-server": input.SSHServer, "ssh-account": input.SSHAccount,
		"audience": input.Audience, "server-public": input.ServerPublicFile}
	if input.Port != 0 {
		options["port"] = strconv.Itoa(input.Port)
	}
	kid, checked, err := jackcmd.Import(ctx, i.owner, input.Server, input.Account, options)
	if err != nil {
		return credentialimport.Output{}, err
	}
	detail := "key " + kid + ", accepted by the server"
	if !checked {
		detail = "key " + kid + ", not checked with the server: the tunnel account may not belong to this session"
	}
	return credentialimport.Output{Stored: "mcp-jack key for " + input.Server + "/" + input.Account, Detail: detail}, nil
}

var errSSH = errors.New("the SSH account was not stored: check the names, login, address and host_key; an existing account is never changed")

func (i *Importer) ssh(ctx context.Context, input credentialimport.SSHInput) (credentialimport.Output, error) {
	var none credentialimport.Output
	if (input.KeyFile == "") == (input.PasswordFile == "") {
		return none, errors.New("give either key_file or password_file")
	}
	if input.PassphraseFile != "" && input.KeyFile == "" {
		return none, errors.New("passphrase_file belongs to key_file")
	}
	kind, credential := "key", []byte(input.KeyFile)
	var passphrase []byte
	var err error
	if input.PasswordFile != "" {
		kind = "password"
		if credential, err = readValue("password_file", input.PasswordFile, maxPassword); err != nil {
			return none, err
		}
	} else if input.PassphraseFile != "" {
		if passphrase, err = readValue("passphrase_file", input.PassphraseFile, maxPassword); err != nil {
			return none, err
		}
	}
	defer clear(credential)
	defer clear(passphrase)
	state, revision, err := jackcmd.State(ctx, i.owner)
	if err != nil {
		return none, err
	}
	// The new account is for agents: it can neither open a human session nor
	// lift a restriction of another account.
	change := owneredit.Change{Action: "add-account", Fields: [][]byte{[]byte(input.Account), []byte(input.Login), []byte(kind), credential, []byte("agent")}}
	var fingerprint string
	for _, server := range state.Servers {
		if server.Name != input.Server {
			continue
		}
		change.ServerID = server.ID
		if input.Address != "" || input.HostKey != "" {
			return none, errors.New("this server is stored already: leave address and host_key out")
		}
		for _, account := range server.Accounts {
			if account.Name == input.Account {
				return none, errors.New("this SSH account exists already; it is never changed")
			}
		}
	}
	if change.ServerID == "" {
		key, err := vault.ParseHostKey([]byte(input.HostKey))
		if err != nil {
			return none, errors.New("host_key: want the public host key line of the new server, such as ssh-ed25519 AAAA...")
		}
		fingerprint = ssh.FingerprintSHA256(key)
		change.Action = "add-server"
		change.Fields = [][]byte{[]byte(input.Server), []byte(input.Address), []byte(input.Account), []byte(input.Login), []byte(kind), credential, []byte("agent"),
			bytes.TrimSpace(ssh.MarshalAuthorizedKey(key))}
	}
	if len(passphrase) != 0 {
		change.Fields = append(change.Fields, passphrase)
	}
	if _, err := owneredit.Dispatch(ownertui.AtRevision(i.owner.Backend(), revision), change); err != nil {
		var reason owneredit.KeyError
		if errors.As(err, &reason) {
			return none, reason
		}
		return none, errSSH
	}
	if _, _, err := jackcmd.State(ctx, i.owner); err != nil {
		return none, errors.New("the SSH account may not be saved; the owner has to look at the database")
	}
	output := credentialimport.Output{Stored: "SSH account " + input.Server + "/" + input.Account}
	if fingerprint != "" {
		output.Detail = "host key " + fingerprint + "; the owner has to compare it before the first use"
	}
	return output, nil
}

func (i *Importer) secret(ctx context.Context, input credentialimport.SecretInput) (credentialimport.Output, error) {
	var none credentialimport.Output
	value, err := readValue("file", input.File, maxSecret)
	if err != nil {
		return none, err
	}
	defer clear(value)
	state, revision, err := jackcmd.State(ctx, i.owner)
	if err != nil {
		return none, err
	}
	if state.OwnerStore == nil {
		return none, errors.New("secrets need a linked application store; the owner links it in ssjack --interactive")
	}
	change := vault.OwnerChange{Action: "add", Name: input.Name, MediaType: "text/plain", Value: value}
	scope := "global secret "
	if input.Server != "" {
		scope = "secret of server " + input.Server + ": "
		for _, server := range state.Servers {
			if server.Name == input.Server {
				change.ServerID = server.ID
			}
		}
		if change.ServerID == "" {
			return none, errors.New("server: no such SSH server entry")
		}
	}
	for _, secret := range state.Secrets {
		if secret.Name == input.Name && secret.ServerID == change.ServerID {
			return none, errors.New("this secret exists already; it is never changed")
		}
	}
	if err := ownertui.AtRevision(i.owner.Backend(), revision).Submit(change); err != nil {
		return none, errors.New("the secret was not stored: check its name; the owner database may be busy")
	}
	if err := i.owner.Backend().Flush(ctx); err != nil {
		return none, errors.New("the secret may not be saved; the owner has to look at the pending change")
	}
	return credentialimport.Output{Stored: scope + input.Name}, nil
}

// readValue reads one secret value; the error never contains any of it.
func readValue(field, path string, limit int64) ([]byte, error) {
	unreadable := errors.New(field + ": not a readable regular file")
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
		return nil, errors.New(field + ": the file is too large or cannot be read")
	}
	value := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(value) == 0 || !utf8.Valid(value) {
		clear(data)
		return nil, errors.New(field + ": want a text file that is not empty")
	}
	return value, nil
}
