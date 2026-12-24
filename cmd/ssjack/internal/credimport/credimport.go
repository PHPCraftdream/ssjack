// Package credimport adds credentials to the open owner database on request of
// the model. It only adds: nothing is replaced, removed or shown. Only a secret
// can be used in the running session.
package credimport

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/creds"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/jackcmd"
	"github.com/PHPCraftdream/ssjack/internal/broker"
	"github.com/PHPCraftdream/ssjack/internal/credentialimport"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerbackend"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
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

func (o managerOwner) ExportCredentialAt(context.Context, uint64, vault.CredentialID) (vault.ExportedCredential, error) {
	return vault.ExportedCredential{}, vault.ErrNoCredential // a model never exports
}

type Importer struct {
	mu    sync.Mutex
	owner creds.Owner
	allow func(secretID string)
}

// New serves the database of the running keeper. allow gets the id of every
// secret that was added, so the session may use it.
func New(manager *ownerdb.Manager, allow func(secretID string)) *Importer {
	return NewFor(managerOwner{manager}, allow)
}

// NewFor serves another kind of open database.
func NewFor(owner creds.Owner, allow func(secretID string)) *Importer {
	return &Importer{owner: owner, allow: allow}
}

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
		"audience": input.Audience, "server-public": input.ServerPublicFile, "encryption": input.Encryption}
	if input.Port != 0 {
		options["port"] = strconv.Itoa(input.Port)
	}
	kid, checked, err := jackcmd.Import(ctx, i.owner, input.Server, input.Account, options, false, false)
	if err != nil {
		return credentialimport.Output{}, err
	}
	detail := "key " + kid + ", accepted by the server"
	if !checked {
		detail = "key " + kid + ", not checked with the server: the tunnel account may not belong to this session"
	}
	return credentialimport.Output{Stored: "mcp-jack key for " + input.Server + "/" + input.Account, Detail: detail}, nil
}

func (i *Importer) ssh(ctx context.Context, input credentialimport.SSHInput) (credentialimport.Output, error) {
	var none credentialimport.Output
	if (input.KeyFile == "") == (input.PasswordFile == "") {
		return none, errors.New("give either key_file or password_file")
	}
	if input.PassphraseFile != "" && input.KeyFile == "" {
		return none, errors.New("passphrase_file belongs to key_file")
	}
	// The new account is for agents: it cannot open a human session.
	account := creds.SSHInput{Login: input.Login, Address: input.Address, HostKey: input.HostKey, Usage: "agent", KeyFile: input.KeyFile}
	var err error
	if input.PasswordFile != "" {
		account.Password, err = creds.ReadValue("password_file", input.PasswordFile, maxPassword)
	} else if input.PassphraseFile != "" {
		account.Passphrase, err = creds.ReadValue("passphrase_file", input.PassphraseFile, maxPassword)
	}
	if err != nil {
		return none, err
	}
	defer clear(account.Password)
	defer clear(account.Passphrase)
	fingerprint, err := creds.PutSSH(ctx, i.owner, creds.Ref{Kind: creds.SSH, Server: input.Server, Account: input.Account}, account, false)
	if err != nil {
		return none, err
	}
	output := credentialimport.Output{Stored: "SSH account " + input.Server + "/" + input.Account}
	if fingerprint != "" {
		output.Detail = "host key " + fingerprint + "; the owner has to compare it before the first use"
	}
	return output, nil
}

func (i *Importer) secret(ctx context.Context, input credentialimport.SecretInput) (credentialimport.Output, error) {
	value, err := creds.ReadValue("file", input.File, maxSecret)
	if err != nil {
		return credentialimport.Output{}, err
	}
	defer clear(value)
	ref := creds.Ref{Kind: creds.Secret, Server: input.Server, Name: input.Name}
	if err := creds.PutSecret(ctx, i.owner, ref, value, false); err != nil {
		return credentialimport.Output{}, err
	}
	if id, err := creds.SecretID(ctx, i.owner, ref); err == nil {
		i.allow(id)
	}
	return credentialimport.Output{Stored: ref.String(), Detail: "write {{" + input.Name + "}} where the value belongs"}, nil
}
