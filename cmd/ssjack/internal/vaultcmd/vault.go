// Package vaultcmd implements the production vault maintenance and key
// interop command surface: the legacy vault CRUD commands, vault maintenance
// (init, passwd, upgrade, backup, check, restore, legacy migration), SSH
// policy editing, host key management, key import/export interop, remote key
// rotation, and the doctor/check safety commands.
package vaultcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/keyfile"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// RunVaultCommand executes the legacy `vault` CRUD command surface
// (init|list|passwd|add|edit|show|remove|public|import|export).
func RunVaultCommand(ctx context.Context, path string, args []string) (int, error) {
	if err := validateVaultArgs(args); err != nil {
		return 1, err
	}
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if args[0] == "init" {
		return runInitProfile(ctx, path, "main")
	}
	secret, err := startup.ReadVaultPassword(ctx, "Vault secret: ", terminal.Secret)
	if err != nil {
		return 1, err
	}
	defer clear(secret)
	v, err := vault.Load(path, secret)
	if err != nil {
		return 1, err
	}
	defer v.Close()
	if writesVault(args[0]) {
		if err := v.ClaimWriter(path); err != nil {
			return 1, err
		}
	}
	if args[0] == "list" {
		var names []string
		for name := range v.Targets {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintln(os.Stdout, name)
		}
		return 0, nil
	}
	if args[0] == "passwd" {
		newSecret, err := terminal.ConfirmedSecretFor("container secret")
		if err != nil {
			return 1, err
		}
		defer clear(newSecret)
		if err := ctx.Err(); err != nil {
			return 1, err
		}
		if err := vault.SaveContext(ctx, path, v, newSecret); err != nil {
			return 1, err
		}
		fmt.Fprintln(os.Stderr, "Vault secret changed. Other copies retain their previous protection.")
		confirm := func(prompt string) ([]byte, error) { return terminal.VisibleInput(prompt, true) }
		if err := offerCopyRemoval(ctx, os.Stderr, path, v.Rotation, confirm); err != nil {
			return 1, err
		}
		return 0, nil
	}
	var generatedPublic []byte
	name := args[1]
	target, exists := v.Targets[name]
	if args[0] != "add" && !exists {
		return 1, errors.New("target does not exist")
	}
	switch args[0] {
	case "show":
		if err := writeProfileSummary(os.Stdout, name, target); err != nil {
			return 1, err
		}
		return 0, nil
	case "public":
		public, err := keyfile.PublicSSH(target.PrivateKey)
		if err != nil {
			return 1, err
		}
		if _, err := os.Stdout.Write(public); err != nil {
			return 1, err
		}
		return 0, nil
	case "export":
		if err := exportVaultKey(ctx, args[2], target.PrivateKey, secret); err != nil {
			return 1, err
		}
		return 0, nil
	case "import":
		private, err := readImportedPrivate(args[2])
		if err != nil {
			return 1, err
		}
		defer clear(private)
		if err := v.ReplaceKey(name, private); err != nil {
			return 1, err
		}
	case "add", "edit":
		if args[0] == "add" && exists {
			return 1, errors.New("target already exists; use vault edit")
		}
		var generatedPrivate []byte
		if args[0] == "add" && len(args) == 3 {
			if err := ctx.Err(); err != nil {
				return 1, err
			}
			generatedPublic, generatedPrivate, err = v.GenerateIdentity()
			if err != nil {
				return 1, err
			}
			defer clear(generatedPrivate)
		}
		updated, err := editVaultTargetWithPrivate(target, exists, generatedPrivate)
		if err != nil {
			return 1, err
		}
		if v.Version == 2 && !exists {
			if err := v.AddProfile(name, updated); err != nil {
				return 1, err
			}
			break
		}
		clear(target.PrivateKey)
		clear(target.Password)
		v.Targets[name] = updated
	case "remove":
		confirmation, err := terminal.Secret("Type the target name to confirm removal: ")
		if err != nil {
			return 1, err
		}
		confirmed := string(confirmation) == name
		clear(confirmation)
		if !confirmed {
			return 1, errors.New("removal cancelled")
		}
		clear(target.PrivateKey)
		clear(target.Password)
		delete(v.Targets, name)
	}
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if err := saveProfileWithInstructions(ctx, func() error { return vault.SaveUnlocked(ctx, path, v) }, os.Stdout, generatedPublic); err != nil {
		return 1, err
	}
	fmt.Fprintln(os.Stderr, "Encrypted vault updated. Imported source files were not changed or removed.")
	return 0, nil
}

func validateVaultArgs(args []string) error {
	if len(args) == 1 && (args[0] == "init" || args[0] == "list" || args[0] == "passwd") {
		return nil
	}
	if len(args) == 2 {
		switch args[0] {
		case "add", "edit", "show", "remove", "public":
			return vault.ValidateName(args[1])
		}
	}
	if len(args) == 3 && args[0] == "add" && args[2] == "--generate-key" {
		return vault.ValidateName(args[1])
	}
	if len(args) == 3 && (args[0] == "import" || args[0] == "export") && args[2] != "" {
		return vault.ValidateName(args[1])
	}
	return errors.New("usage: ssjack [--vault <file>] vault init|list|passwd|add <name> [--generate-key]|edit <name>|show <name>|remove <name>|public <name>|import <name> <file>|export <name> <file>")
}

func credentialField(prompt, previous string, editing bool) (string, error) {
	if editing {
		prompt += " (Enter to keep)"
	}
	value, err := terminal.TerminalInput(prompt+": ", editing)
	if err != nil {
		return "", err
	}
	defer clear(value)
	if len(value) == 0 && editing {
		return previous, nil
	}
	return strings.TrimSpace(string(value)), nil
}

// offerCopyRemoval lists the automatic copies of a database after a secret
// change and deletes them only after an exact DELETE. Without input they stay.
func offerCopyRemoval(ctx context.Context, output io.Writer, path string, journal *vault.RotationJournal, input func(string) ([]byte, error)) error {
	fmt.Fprintln(output, "If the previous secret may be compromised, changing it is not enough: replace the SSH keys and passwords, proxy and remote MCP credentials, and the application-store passphrase (this needs a new store).")
	copies, err := vault.ListCopies(path)
	if err != nil {
		fmt.Fprintln(output, "Could not list older copies next to the database; inspect that directory yourself.")
		return nil
	}
	var removable []vault.Copy
	for _, c := range copies {
		switch {
		case strings.HasPrefix(c.Label, "new-key"):
			fmt.Fprintf(output, "Key recovery file, protected by its own recovery secret and kept: %q\n", c.Path)
		case rotationNeeds(journal, c):
			fmt.Fprintf(output, "Copy that an earlier secret opens, kept because the key rotation journal refers to it: %q\n", c.Path)
		default:
			fmt.Fprintf(output, "Copy that an earlier secret opens: %q\n", c.Path)
			removable = append(removable, c)
		}
	}
	fmt.Fprintln(output, "Backups under other names, exports and copies elsewhere are not listed.")
	if len(removable) == 0 || ctx.Err() != nil {
		return nil
	}
	answer, err := input("Type DELETE to remove the unreferenced copies listed above (Enter keeps them): ")
	confirmed := err == nil && string(answer) == "DELETE"
	clear(answer)
	if !confirmed || ctx.Err() != nil {
		fmt.Fprintln(output, "Copies kept.")
		return nil
	}
	failed := false
	for _, c := range removable {
		if err := vault.RemoveCopy(c); err != nil {
			failed = true
			fmt.Fprintf(output, "Not removed: %q\n", c.Path)
			continue
		}
		fmt.Fprintf(output, "Removed: %q\n", c.Path)
	}
	if failed {
		return errors.New("vault secret was changed, but some older copies were not removed")
	}
	return nil
}

func rotationNeeds(journal *vault.RotationJournal, c vault.Copy) bool {
	if journal == nil || journal.Phase == vault.RotationCancelled {
		return false
	}
	return c.Label == "rotation-"+journal.ID ||
		journal.RecoveryPath != "" && strings.EqualFold(filepath.Base(journal.RecoveryPath), filepath.Base(c.Path))
}

// readBoundedFile never puts the path into an error: a secret may have been
// typed into the hidden path prompt by mistake.
func readBoundedFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, inputFileError(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input file is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, inputFileError(err)
	}
	defer file.Close()
	return keys.ReadBounded(file, limit)
}

func inputFileError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("input file was not found")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("access to the input file was denied")
	}
	return errors.New("input file could not be opened")
}

// warnGitCheckout warns whenever the database is inside a Git working tree:
// ignore rules cannot be verified reliably without Git.
func warnGitCheckout(output io.Writer, path string) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return
	}
	for dir := filepath.Dir(absolute); ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			relative, err := filepath.Rel(dir, absolute)
			if err != nil {
				return
			}
			fmt.Fprintf(output, "Warning: this database is inside a Git working tree. Never commit it or its recovery copies. Unless already ignored, add these lines to .gitignore:\n  /%s\n  *.ssjack.ktav\n  .ssjack-vault-*\n", filepath.ToSlash(relative))
			return
		}
		if filepath.Dir(dir) == dir {
			return
		}
	}
}

func editVaultTargetWithPrivate(target vault.Target, editing bool, generated []byte) (vault.Target, error) {
	fmt.Fprintln(os.Stderr, "Credential fields are entered without echo. The server public key must already be verified through a trusted channel.")
	var err error
	target.Address, err = credentialField("SSH address (host:port)", target.Address, editing)
	if err != nil {
		return vault.Target{}, err
	}
	target.User, err = credentialField("SSH user", target.User, editing)
	if err != nil {
		return vault.Target{}, err
	}
	imported := append([]byte(nil), generated...)
	defer func() { clear(imported) }()
	if len(generated) == 0 {
		keyPath, err := credentialField("SSH private key file (OpenSSH, PEM, or ssjack)", "", editing)
		if err != nil {
			return vault.Target{}, err
		}
		if keyPath != "" {
			imported, err = readImportedPrivate(keyPath)
			if err != nil {
				return vault.Target{}, err
			}
		}
	}
	hostPath, err := credentialField("Verified server public key file (.pub)", "", editing)
	if err != nil {
		return vault.Target{}, err
	}
	if hostPath != "" {
		data, err := readBoundedFile(hostPath, 16384)
		if err != nil {
			return vault.Target{}, err
		}
		key, err := vault.ParseHostKey(data)
		clear(data)
		if err != nil {
			return vault.Target{}, err
		}
		target.HostKeys = []string{string(ssh.MarshalAuthorizedKey(key))}
	}
	if imported != nil {
		target.PrivateKey = imported
		target.Password = nil
	}
	usage, err := terminal.TerminalInput("Usage both/human/agent (Enter keeps current or defaults to both): ", true)
	if err != nil {
		return vault.Target{}, err
	}
	if len(usage) != 0 {
		target.Usage = string(usage)
	}
	clear(usage)
	if err := target.Validate(); err != nil {
		return vault.Target{}, err
	}
	target.PrivateKey = append([]byte(nil), target.PrivateKey...)
	target.Password = append([]byte(nil), target.Password...)
	return target, nil
}

// openManagedVault loads the encrypted database after an interactive vault
// secret prompt without claiming the writer role.
func openManagedVault(ctx context.Context, path string) (*vault.Vault, []byte, error) {
	secret, err := startup.ReadVaultPassword(ctx, "Vault secret: ", terminal.Secret)
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.Load(path, secret)
	if err != nil {
		clear(secret)
		return nil, nil, err
	}
	return v, secret, nil
}

// openManagedVaultForWrite additionally claims the single-writer admission
// before any command effect is attempted.
func openManagedVaultForWrite(ctx context.Context, path string) (*vault.Vault, []byte, error) {
	loaded, secret, err := openManagedVault(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if err := loaded.ClaimWriter(path); err != nil {
		loaded.Close()
		clear(secret)
		return nil, nil, err
	}
	return loaded, secret, nil
}

func writesVault(action string) bool {
	switch action {
	case "passwd", "add", "edit", "remove", "import":
		return true
	}
	return false
}

// runInitEmpty creates an encrypted database without any SSH account.
func runInitEmpty(ctx context.Context, path string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if err := keys.RequireNewPath(path); err != nil {
		return 1, err
	}
	warnGitCheckout(os.Stderr, path)
	secret, err := terminal.ConfirmedSecretFor("database secret")
	if err != nil {
		return 1, err
	}
	defer clear(secret)
	v := vault.NewDirectory()
	defer v.Close()
	if err := vault.CreateWithRecords(ctx, path, v, secret); err != nil {
		return 1, err
	}
	fmt.Fprintln(os.Stderr, "Created encrypted database without an SSH account. Add an mcp-jack key with ssjack jack.")
	return 0, nil
}

// runInitProfile creates a new encrypted database and its first profile.
func runInitProfile(ctx context.Context, path, name string) (int, error) {
	return runInitProfileWithKey(ctx, path, name, false)
}

func runInitProfileWithKey(ctx context.Context, path, name string, generate bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if err := keys.RequireNewPath(path); err != nil {
		return 1, err
	}
	warnGitCheckout(os.Stderr, path)
	secret, err := terminal.ConfirmedSecretFor("database secret")
	if err != nil {
		return 1, err
	}
	defer clear(secret)
	v := vault.New()
	var public, private []byte
	if generate {
		if err := ctx.Err(); err != nil {
			return 1, err
		}
		v, err = vault.NewUnlocked(secret)
		if err != nil {
			return 1, err
		}
		defer v.Close()
		if err := ctx.Err(); err != nil {
			return 1, err
		}
		public, private, err = v.GenerateIdentity()
		if err != nil {
			return 1, err
		}
		defer clear(private)
	} else {
		defer v.Close()
	}
	fmt.Fprintln(os.Stderr, "Configure the first encrypted profile:", name)
	target, err := editVaultTargetWithPrivate(vault.Target{}, false, private)
	if err != nil {
		return 1, err
	}
	defer clear(target.PrivateKey)
	defer clear(target.Password)
	if err := v.InitializeDirectory(name, target); err != nil {
		return 1, err
	}
	save := func() error {
		if generate {
			return vault.CreateUnlocked(ctx, path, v)
		}
		return vault.CreateWithRecords(ctx, path, v, secret)
	}
	if err := saveProfileWithInstructions(ctx, save, os.Stdout, public); err != nil {
		return 1, err
	}
	fmt.Fprintln(os.Stderr, "Created encrypted database and complete profile:", name)
	return 0, nil
}
