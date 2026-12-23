// Package ownerclone copies caller-owned owner state without reading a database.
package ownerclone

import (
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func cloneMCP(metadata mcpdirectory.Metadata) mcpdirectory.Metadata {
	out := mcpdirectory.Metadata{}
	if metadata.Servers != nil {
		out.Servers = append([]mcpdirectory.ServerMetadata{}, metadata.Servers...)
	}
	if metadata.Accounts != nil {
		out.Accounts = append([]mcpdirectory.AccountMetadata{}, metadata.Accounts...)
		for i := range out.Accounts {
			if metadata.Accounts[i].HeaderNames != nil {
				out.Accounts[i].HeaderNames = append([]string{}, metadata.Accounts[i].HeaderNames...)
			}
		}
	}
	if metadata.Last != nil {
		out.Last = make(map[string][]mcpdirectory.Binding, len(metadata.Last))
		for id, bindings := range metadata.Last {
			if bindings == nil {
				out.Last[id] = nil
			} else {
				out.Last[id] = append([]mcpdirectory.Binding{}, bindings...)
			}
		}
	}
	return out
}

func Preview(p vault.ImportPreview) vault.ImportPreview {
	out := vault.ImportPreview{Encrypted: p.Encrypted, Servers: make([]vault.ImportServer, 0, len(p.Servers)), Secrets: append([]vault.ImportSecret{}, p.Secrets...), RemoteMCP: cloneMCP(p.RemoteMCP), Conflicts: append([]vault.ImportConflict{}, p.Conflicts...)}
	for _, server := range p.Servers {
		server.Fingerprints = append([]string{}, server.Fingerprints...)
		server.Accounts = append([]vault.ImportAccount(nil), server.Accounts...)
		out.Servers = append(out.Servers, server)
	}
	return out
}
