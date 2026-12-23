// Package owneredit owns the closed directory mutations shared by local and IPC owners.
package owneredit

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/PHPCraftdream/ssjack/internal/keyfile"
	"github.com/PHPCraftdream/ssjack/internal/ownermcp"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/sshproxy"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

var ErrChange = errors.New("invalid owner directory change")

// KeyError is a fixed, content-free reason a private-key file was refused.
type KeyError string

func (e KeyError) Error() string        { return string(e) }
func (e KeyError) Is(target error) bool { return target == ErrChange }

const (
	ErrKeyUnreadable         KeyError = "cannot read the SSH private-key file: it must be an existing regular file of at most 1 MiB"
	ErrKeyFormat             KeyError = "unsupported or invalid SSH private-key file format"
	ErrKeyPassphraseRequired KeyError = "the SSH private-key file is encrypted: enter its key passphrase"
	ErrKeyPassphrase         KeyError = "cannot decrypt the SSH private-key file: wrong key passphrase or damaged file"
)

// UnencryptedKeyNotice is shown after importing a key file without a passphrase.
const UnencryptedKeyNotice = "The source SSH key file is unencrypted and remains on disk unchanged; ssjack encrypted only its own copy."

// ErrUnencryptedSource is not a failure: the change was applied from a key file
// without a passphrase. It carries that fact across the owner channel.
var ErrUnencryptedSource = errors.New("applied from an unencrypted private-key file")

const maxKeyFile = 1 << 20

// PassphraseField is the index of the optional key passphrase that may follow
// the fixed fields of an SSH identity action, or -1.
func PassphraseField(action string) int {
	switch action {
	case "add-server":
		return 8
	case "add-account", "edit-account":
		return 5
	}
	return -1
}

type Change = ownerpacket.DirectoryChange

// Dispatch applies the change and reports whether it imported an unencrypted key file.
func Dispatch(backend interface {
	Edit(func(*vault.Vault) error) error
}, change Change) (unencrypted bool, err error) {
	if remote, ok := backend.(interface{ ApplyDirectory(Change) error }); ok {
		change.Report = importsKey(change)
		err = remote.ApplyDirectory(change)
		if errors.Is(err, ErrUnencryptedSource) {
			return true, nil
		}
		return false, err
	}
	err = backend.Edit(func(v *vault.Vault) error {
		var failed error
		unencrypted, failed = Import(v, change)
		return failed
	})
	return unencrypted && err == nil, err
}

// Report is the keeper's outcome for one change. A peer that did not ask gets
// only the codes it already knows.
func Report(asked, unencrypted bool, err error) error {
	var key KeyError
	switch {
	case !asked && errors.As(err, &key):
		return ErrChange
	case asked && unencrypted && err == nil:
		return ErrUnencryptedSource
	}
	return err
}

func importsKey(f Change) bool {
	if !f.Valid() {
		return false
	}
	switch f.Action {
	case "add-server":
		return string(f.Fields[4]) == "key" && len(f.Fields[5]) != 0
	case "add-account", "edit-account":
		return string(f.Fields[2]) == "key" && len(f.Fields[3]) != 0
	}
	return false
}

func Apply(v *vault.Vault, f Change) error {
	_, err := Import(v, f)
	return err
}

// Import is Apply that also reports, from the bytes it imported, whether the key
// file needed no passphrase.
func Import(v *vault.Vault, f Change) (unencrypted bool, err error) {
	err = apply(v, f, &unencrypted)
	return unencrypted && err == nil, err
}

func apply(v *vault.Vault, f Change, unencrypted *bool) error {
	if !f.Valid() {
		return ErrChange
	}
	if strings.Contains(f.Action, "-mcp-") {
		return ownermcp.Apply(v, f)
	}
	text := func(index int) string { return string(f.Fields[index]) }
	if f.Action == "edit-proxy" {
		return editProxy(v, f)
	}
	if f.Action == "edit-server" {
		return Server(v, f.ServerID, text(0), text(1))
	}
	if f.Action == "rename-server" {
		return v.RenameServer(f.ServerID, text(0))
	}
	switch f.Action {
	case "remove-server", "remove-account":
		if text(0) != "REMOVE" {
			return ErrChange
		}
		if f.Action == "remove-server" {
			return v.RemoveServer(f.ServerID)
		}
		return v.RemoveAccount(f.ServerID, f.Account)
	}
	start, account := 1, text(0)
	var target vault.Target
	if f.Action == "add-server" {
		start, account = 3, text(2)
		target.Address = text(1)
		for _, encoded := range strings.Split(text(7), "|") {
			target.HostKeys = append(target.HostKeys, strings.TrimSpace(encoded))
		}
	} else {
		server, exists := v.Servers[f.ServerID]
		if !exists {
			return ErrChange
		}
		profile, exists := server.Accounts[account]
		if f.Action == "edit-account" {
			if !exists || account != f.Account {
				return ErrChange
			}
			target = v.Targets[profile]
		} else {
			if exists {
				return ErrChange
			}
			for _, profile := range server.Accounts {
				previous := v.Targets[profile]
				target.Address, target.HostKeys = previous.Address, previous.HostKeys
				break
			}
		}
	}
	target.User, target.Usage = text(start), text(start+3)
	kind, credential := text(start+1), f.Fields[start+2]
	if kind != "key" && kind != "password" {
		return ErrChange
	}
	var imported []byte
	if len(credential) != 0 {
		if kind == "password" {
			target.Password, target.PrivateKey = credential, nil
		} else {
			var err error
			var passphrase []byte
			if index := PassphraseField(f.Action); len(f.Fields) > index {
				passphrase = f.Fields[index]
			}
			imported, *unencrypted, err = loadPrivateKey(string(credential), passphrase)
			if err != nil {
				return err
			}
			defer clear(imported)
			target.PrivateKey, target.Password = imported, nil
		}
	} else if (kind == "key" && len(target.PrivateKey) == 0) || (kind == "password" && len(target.Password) == 0) {
		return ErrChange
	}
	if f.Action == "add-server" {
		_, err := v.AddServer(text(0), account, target)
		return err
	}
	return v.SetAccount(f.ServerID, account, target)
}

func editProxy(v *vault.Vault, f Change) error {
	if len(f.Fields) != 4 {
		return ErrChange
	}
	kind := string(f.Fields[0])
	if kind == "direct" {
		return v.SetServerProxy(f.ServerID, nil)
	}
	route := &sshproxy.Config{Type: kind, Address: string(f.Fields[1]), Username: string(f.Fields[2]), Password: append([]byte(nil), f.Fields[3]...)}
	defer route.Clear()
	if route.Username != "" && len(route.Password) == 0 {
		server, exists := v.Servers[f.ServerID]
		if !exists {
			return ErrChange
		}
		for _, profile := range server.Accounts {
			previous := v.Targets[profile].Proxy
			if previous == nil || previous.Type != route.Type || previous.Address != route.Address || previous.Username != route.Username {
				return ErrChange
			}
			route.Password = append([]byte(nil), previous.Password...)
			break
		}
	}
	if route.Validate() != nil || route.Type == "" {
		return ErrChange
	}
	return v.SetServerProxy(f.ServerID, route)
}

func Server(v *vault.Vault, id, address, replacement string) error {
	server, exists := v.Servers[id]
	if !exists {
		return ErrChange
	}
	var pins []string
	if replacement != "" {
		for _, pin := range strings.Split(replacement, "|") {
			pins = append(pins, strings.TrimSpace(pin))
		}
	}
	updated := make(map[string]vault.Target, len(server.Accounts))
	for _, profile := range server.Accounts {
		target := v.Targets[profile]
		target.Address = address
		if len(pins) != 0 {
			target.HostKeys = append([]string(nil), pins...)
		}
		if err := target.Validate(); err != nil {
			return ErrChange
		}
		updated[profile] = target
	}
	for profile, target := range updated {
		v.Targets[profile] = target
	}
	return nil
}

func loadPrivateKey(path string, passphrase []byte) (imported []byte, unencrypted bool, err error) {
	data, err := readPrivateKey(path)
	if err != nil {
		return nil, false, err
	}
	defer clear(data)
	encrypted, err := keyfile.RequiresPassphrase(data)
	if err != nil {
		return nil, false, ErrKeyFormat
	}
	if encrypted && len(passphrase) == 0 {
		return nil, false, ErrKeyPassphraseRequired
	}
	imported, err = keyfile.ImportSSH(data, passphrase)
	if err != nil {
		if encrypted {
			return nil, false, ErrKeyPassphrase
		}
		return nil, false, ErrKeyFormat
	}
	return imported, !encrypted, nil
}

// readPrivateKey reads into one exactly sized buffer so no partial copies remain.
func readPrivateKey(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrKeyUnreadable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxKeyFile {
		return nil, ErrKeyUnreadable
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(file, data); err != nil {
		clear(data)
		return nil, ErrKeyUnreadable
	}
	var extra [1]byte
	defer clear(extra[:])
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		clear(data)
		return nil, ErrKeyUnreadable
	}
	return data, nil
}
