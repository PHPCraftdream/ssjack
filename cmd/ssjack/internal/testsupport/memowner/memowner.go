// Package memowner is an owner database in memory for command tests. Every
// change needs the revision its caller has read, as in the real backends.
package memowner

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type Owner struct {
	Vault    *vault.Vault
	Revision uint64
}

func New() *Owner {
	v := vault.NewDirectory()
	v.RemoteMCP = mcpdirectory.New()
	return &Owner{Vault: v, Revision: 1}
}

func (o *Owner) Backend() ownertui.Backend { return backend{owner: o} }

func (o *Owner) JackProvider(uint64) ownerjack.SSHProvider { return provider{o.Vault} }

func (o *Owner) JackSignerAt(_ context.Context, revision uint64, accountID string) (*mcpdirectory.JackSigner, error) {
	if revision != o.Revision {
		return nil, errRevision
	}
	binding, err := o.Vault.RemoteMCP.JackBindingCopy(accountID)
	if err != nil {
		return nil, err
	}
	return mcpdirectory.NewJackSigner(binding)
}

func (o *Owner) ExportCredentialAt(_ context.Context, revision uint64, selected vault.CredentialID) (vault.ExportedCredential, error) {
	if revision != o.Revision {
		return vault.ExportedCredential{}, errRevision
	}
	return o.Vault.ExportCredential(selected)
}

type provider struct{ vault *vault.Vault }

func (p provider) AgentSSH(_ context.Context, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	profile, err := p.vault.AccountProfile(server, account)
	if err != nil {
		return nil, "", nil, err
	}
	target := p.vault.Targets[profile]
	config, err := target.ClientConfig()
	if err != nil {
		return nil, "", nil, err
	}
	pin, err := vault.ParseHostKey([]byte(target.HostKeys[0]))
	return config, target.Address, []ssh.PublicKey{pin}, err
}

var errRevision = errors.New("another revision")

// backend implements the methods that commands use; the others panic.
type backend struct {
	ownertui.Backend
	owner *Owner
	at    uint64
}

func (b backend) AtRevision(revision uint64) ownertui.Backend {
	return backend{owner: b.owner, at: revision}
}
func (b backend) Flush(context.Context) error        { return nil }
func (b backend) ImportStatus() ownerdb.ImportStatus { return ownerdb.ImportStatus{} }
func (b backend) Status() ownerdb.Status {
	var status ownerdb.Status
	status.Database.Revision, status.Database.SavedRevision = b.owner.Revision, b.owner.Revision
	return status
}
func (b backend) Metadata() (vault.DirectoryMetadata, error) {
	v := b.owner.Vault
	metadata := vault.DirectoryMetadata{RemoteMCP: v.RemoteMCP.Metadata(), Secrets: map[string]vault.SecretBinding{}}
	for id, server := range v.Servers {
		entry := vault.ServerMetadata{ID: id, Name: server.Name}
		for name, profile := range server.Accounts {
			target := v.Targets[profile]
			entry.Address = target.Address
			authentication := "key"
			if len(target.Password) != 0 {
				authentication = "password"
			}
			entry.Accounts = append(entry.Accounts, vault.AccountMetadata{Name: name, Profile: profile, User: target.User, Authentication: authentication, Usage: target.Usage})
		}
		metadata.Servers = append(metadata.Servers, entry)
	}
	for id, secret := range v.Secrets {
		metadata.Secrets[id] = secret
	}
	return metadata, nil
}

func (b backend) Edit(edit func(*vault.Vault) error) error {
	if b.at != b.owner.Revision {
		return errRevision
	}
	if err := edit(b.owner.Vault); err != nil {
		return err
	}
	b.owner.Revision++
	return nil
}
func (b backend) AddMCPJackBinding(id string, binding mcpdirectory.JackBinding) error {
	return b.Edit(func(v *vault.Vault) error { return v.AddRemoteMCPJackBinding(id, binding) })
}
func (b backend) ReplaceMCPJackBinding(id string, token mcpdirectory.BindingToken, binding mcpdirectory.JackBinding) error {
	return b.Edit(func(v *vault.Vault) error { return v.ReplaceRemoteMCPJackBinding(id, token, binding) })
}
func (b backend) RemoveMCPJackBinding(id string, token mcpdirectory.BindingToken) error {
	return b.Edit(func(v *vault.Vault) error { return v.RemoveRemoteMCPJackBinding(id, token) })
}
func (b backend) Submit(change vault.OwnerChange) error {
	return b.Edit(func(v *vault.Vault) error {
		if change.Action == "remove" {
			return v.RemoveSecretBinding(change.AliasID)
		}
		_, err := v.SetSecret(change.AliasID, change.Name, change.ServerID, change.Value)
		return err
	})
}

// GlobalSecrets returns the values of all global secrets by name.
func (o *Owner) GlobalSecrets() map[string][]byte {
	chosen := map[string]bool{}
	for id := range o.Vault.Secrets {
		chosen[id] = true
	}
	return o.Vault.UsableSecrets("", chosen)
}
