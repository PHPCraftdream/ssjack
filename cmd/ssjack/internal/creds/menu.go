package creds

import (
	"context"
	"errors"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/jackcmd"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
)

// Menu does the credential actions of the owner menu.
type Menu struct{ Owner Owner }

func (m Menu) Credential(ctx context.Context, r ownertui.CredentialRequest) (string, error) {
	notice, err := m.run(ctx, r)
	if err != nil {
		return "", ownertui.CredentialError(err.Error())
	}
	return notice, nil
}

func (m Menu) run(ctx context.Context, r ownertui.CredentialRequest) (string, error) {
	_, revision, err := jackcmd.State(ctx, m.Owner)
	if err != nil {
		return "", err
	}
	if revision != r.Revision {
		return "", errors.New("the database changed since this form was opened; look again")
	}
	ref := Ref{Server: r.Server, Account: r.Account, Name: r.Secret}
	const source = "The source file stays on disk; delete it when you no longer need it."
	switch r.Action {
	case "remove-server":
		return "", DeleteServer(ctx, m.Owner, r.Server)
	case "remove-account":
		ref.Kind = SSH
		return "", Delete(ctx, m.Owner, ref)
	case "import-secret":
		value, err := ReadValue("value file", r.Values["Value file"], maxValue)
		if err != nil {
			return "", err
		}
		defer clear(value)
		return source, PutSecret(ctx, m.Owner, Ref{Kind: Secret, Server: r.Server, Name: r.Values["Secret name"]}, value, false)
	case "import-jack-key":
		_, _, err := jackcmd.Import(ctx, m.Owner, r.Values["MCP server name"], r.Values["MCP account name"], map[string]string{
			"key-file": r.Values["Key file"], "ssh-server": r.Values["SSH server"], "ssh-account": r.Values["SSH account"], "encryption": r.Values["Encryption"]}, false, true)
		return source, err
	case "edit-jack-encryption":
		return "", jackcmd.SetEncryption(ctx, m.Owner, r.Server, r.Account, r.Values["Encryption"])
	}
	kind, known := map[string]string{"export-ssh": SSH, "export-secret": Secret, "export-jack-key": Jack, "export-mcp-credential": MCP}[r.Action]
	if !known {
		return "", ErrArguments
	}
	ref.Kind = kind
	path := r.Values["Destination"]
	if keys.RequireNewPath(path) != nil {
		return "", errors.New("the destination must be a new file in an existing folder")
	}
	return "Exported without encryption: " + ref.String() + ".", Export(ctx, m.Owner, ref, path, nil)
}
