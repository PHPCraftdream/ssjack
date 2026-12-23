package creds

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/jackcmd"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

var ErrArguments = errors.New("usage: ssjack cred list | set|import|export|delete ssh|jack|secret|mcp [OPTIONS]; see ssjack help cred")

const (
	maxValue = 16 << 10
	maxLine  = 4 << 10
)

// switches are the options without a value.
var switches = []string{"replace", "plaintext", "yes"}

// options lists what one action accepts for one kind.
func options(action, kind string) []string {
	accepted := map[string][]string{
		"set ssh": {"login", "address", "host-key-file", "usage", "replace"}, "import ssh": {"login", "address", "host-key-file", "usage", "replace", "key-file", "passphrase-file", "password-file"},
		"set secret": {"replace"}, "import secret": {"file", "replace"},
		"set mcp": {"url", "auth", "login", "replace"}, "import mcp": {"url", "auth", "login", "replace", "file"},
		"import jack": {"key-file", "url", "ssh-server", "ssh-account", "port", "audience", "server-public", "encryption", "replace"},
	}[action+" "+kind]
	switch action {
	case "export":
		accepted = []string{"to", "plaintext"}
	case "delete":
		accepted = []string{"yes"}
	}
	return accepted
}

type request struct {
	action string
	ref    Ref
	values map[string]string
}

func (r request) has(name string) bool { _, ok := r.values[name]; return ok }

func parse(args []string, server, account string) (request, error) {
	r := request{values: map[string]string{}}
	if len(args) == 1 && args[0] == "list" && server == "" && account == "" {
		r.action = "list"
		return r, nil
	}
	if len(args) < 2 || !slices.Contains([]string{SSH, Jack, Secret, MCP}, args[1]) || !slices.Contains([]string{"set", "import", "export", "delete"}, args[0]) {
		return r, ErrArguments
	}
	r.action, r.ref.Kind = args[0], args[1]
	if r.action == "set" && r.ref.Kind == Jack {
		return r, errors.New("a new mcp-jack key is made with ssjack jack enroll (with an invite) or ssjack jack keygen")
	}
	names := map[string]*string{"server": &r.ref.Server, "account": &r.ref.Account}
	if r.ref.Kind == Secret {
		names = map[string]*string{"server": &r.ref.Server, "name": &r.ref.Name}
		if account != "" {
			return r, ErrArguments
		}
	}
	r.ref.Server, r.ref.Account = server, account
	accepted := options(r.action, r.ref.Kind)
	for i := 2; i < len(args); i++ {
		name, value, assigned := strings.Cut(strings.TrimPrefix(args[i], "--"), "=")
		target, selector := names[name]
		if !strings.HasPrefix(args[i], "--") || r.has(name) || !selector && !slices.Contains(accepted, name) {
			return r, ErrArguments
		}
		if slices.Contains(switches, name) {
			if assigned {
				return r, ErrArguments
			}
			value = "true"
		} else if !assigned {
			if i++; i == len(args) {
				return r, ErrArguments
			}
			value = args[i]
		}
		if value == "" || len(value) > maxLine || strings.ContainsFunc(value, func(c rune) bool { return c < 0x20 || c == 0x7f }) || selector && *target != "" && *target != value {
			return r, ErrArguments
		}
		if selector {
			*target = value
		}
		r.values[name] = value
	}
	for name, target := range names {
		if *target == "" && name == "server" && r.ref.Kind == Secret {
			continue
		}
		if vault.ValidateName(*target) != nil {
			return r, fmt.Errorf("--%s: a name of 1 to 64 letters, digits, dots, dashes or underscores is required", name)
		}
	}
	for option, needed := range map[string]bool{"to": r.action == "export", "file": r.action == "import" && (r.ref.Kind == Secret || r.ref.Kind == MCP), "key-file": r.action == "import" && r.ref.Kind == Jack} {
		if needed && !r.has(option) {
			return r, fmt.Errorf("--%s FILE is required", option)
		}
	}
	return r, nil
}

// Run executes one command on the unlocked database.
func Run(ctx context.Context, flags *flag.FlagSet, path, server, account string, args []string) (int, error) {
	invalid := false
	flags.Visit(func(f *flag.Flag) {
		if !slices.Contains([]string{"vault", "server", "account", "vault-password"}, f.Name) {
			invalid = true
		}
	})
	if invalid {
		return 1, ErrArguments
	}
	r, err := parse(args, server, account)
	if err != nil {
		return 1, err
	}
	password, err := startup.ReadVaultPassword(ctx, "Vault secret: ", terminal.Secret)
	if err != nil {
		return 1, err
	}
	control, err := ownercontrol.Open(ctx, path, password)
	clear(password)
	if err != nil {
		return 1, ownercontrol.ErrControl
	}
	defer control.Detach()
	c := &command{ctx: ctx, owner: control, request: r, out: os.Stdout, notes: os.Stderr, hidden: terminal.Secret, visible: terminal.VisibleInput}
	err = c.run()
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if closeErr := control.Close(closeCtx); closeErr != nil && err == nil {
		err = errors.New("the database did not close cleanly")
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

type command struct {
	ctx   context.Context
	owner Owner
	request
	out, notes io.Writer
	hidden     func(prompt string) ([]byte, error)
	visible    func(prompt string, allowEmpty bool) ([]byte, error)
}

func (c *command) run() error {
	switch c.action {
	case "list":
		return c.list()
	case "export":
		return c.export()
	case "delete":
		if !c.has("yes") {
			answer, err := c.visible("Delete "+c.ref.String()+"? There is no undo. Type DELETE: ", true)
			if err != nil {
				return err
			}
			if string(answer) != "DELETE" {
				return errors.New("nothing was deleted")
			}
		}
		if err := Delete(c.ctx, c.owner, c.ref); err != nil {
			return err
		}
		return c.say("Deleted " + c.ref.String() + ".")
	}
	return c.put()
}

func (c *command) say(text string) error {
	_, err := fmt.Fprintln(c.out, text)
	return err
}

// put sets a value from a hidden prompt or imports it from a file.
func (c *command) put() error {
	replace := c.has("replace")
	note := ""
	err := Check(c.ctx, c.owner, c.ref, replace) // before anything is asked
	if errors.Is(err, errExists) {
		return errors.New("this credential exists already; add --replace to change it")
	}
	if err != nil {
		return err
	}
	switch c.ref.Kind {
	case Jack:
		note, err = c.importJack(replace)
	case SSH:
		note, err = c.putSSH(replace)
	case Secret:
		var value []byte
		if value, err = c.value("file", "Value of "+c.ref.Name+": ", maxValue); err == nil {
			defer clear(value)
			err = PutSecret(c.ctx, c.owner, c.ref, value, replace)
		}
		note = " Write {{" + c.ref.Name + "}} where an agent has to use it."
	case MCP:
		var value []byte
		if value, err = c.value("file", "Password or token: ", maxValue); err == nil {
			defer clear(value)
			err = PutMCP(c.ctx, c.owner, c.ref, MCPInput{URL: c.values["url"], Auth: c.values["auth"], Login: c.values["login"], Value: value}, replace)
		}
	}
	if err != nil {
		return err
	}
	if c.action == "import" {
		fmt.Fprintln(c.notes, "The source file stays on disk; delete it when you no longer need it.")
	}
	return c.say("Stored " + c.ref.String() + "." + note)
}

// value reads a file named by the option, or asks.
func (c *command) value(option, prompt string, limit int64) ([]byte, error) {
	if path, ok := c.values[option]; ok {
		return ReadValue("--"+option, path, limit)
	}
	return c.hidden(prompt)
}

func (c *command) putSSH(replace bool) (string, error) {
	input := SSHInput{Login: c.values["login"], Address: c.values["address"], Usage: c.values["usage"], KeyFile: c.values["key-file"]}
	if c.action == "import" && c.has("key-file") == c.has("password-file") {
		return "", errors.New("give either --key-file or --password-file")
	}
	if c.has("passphrase-file") && !c.has("key-file") {
		return "", errors.New("--passphrase-file belongs to --key-file")
	}
	if path, ok := c.values["host-key-file"]; ok {
		key, err := ReadValue("--host-key-file", path, maxValue)
		if err != nil {
			return "", err
		}
		input.HostKey = string(key)
	}
	var err error
	if input.KeyFile == "" {
		if input.Password, err = c.value("password-file", "SSH password: ", maxLine); err != nil {
			return "", err
		}
		defer clear(input.Password)
	} else if c.has("passphrase-file") {
		if input.Passphrase, err = c.value("passphrase-file", "", maxLine); err != nil {
			return "", err
		}
	}
	defer func() { clear(input.Passphrase) }()
	fingerprint, err := PutSSH(c.ctx, c.owner, c.ref, input, replace)
	if errors.Is(err, owneredit.ErrKeyPassphraseRequired) {
		if input.Passphrase, err = c.hidden("Key passphrase: "); err != nil {
			return "", err
		}
		fingerprint, err = PutSSH(c.ctx, c.owner, c.ref, input, replace)
	}
	if fingerprint != "" {
		fingerprint = " Host key " + fingerprint + "."
	}
	return fingerprint, err
}

func (c *command) importJack(replace bool) (string, error) {
	values := map[string]string{}
	for _, name := range options("import", Jack) {
		if name != "replace" {
			values[name] = c.values[name]
		}
	}
	kid, _, err := jackcmd.Import(c.ctx, c.owner, c.ref.Server, c.ref.Account, values, replace, true)
	return " The server accepted the key " + kid + ".", err
}

func (c *command) export() error {
	path := c.values["to"]
	if err := keys.RequireNewPath(path); err != nil {
		return errors.New("--to: want a new file in an existing folder")
	}
	state, _, err := jackcmd.State(c.ctx, c.owner)
	if err != nil {
		return err
	}
	f, err := find(state, c.ref)
	if err != nil {
		return err
	}
	if !f.exists {
		return ErrMissing
	}
	var passphrase []byte
	if !c.has("plaintext") {
		if c.ref.Kind != SSH || f.account.Authentication != "key" {
			return errors.New("the file would hold the value unencrypted; add --plaintext if you want that, or make an encrypted archive with ssjack owner export")
		}
		if passphrase, err = c.hidden("New passphrase of the exported key: "); err != nil {
			return err
		}
		defer clear(passphrase)
		again, err := c.hidden("Repeat the passphrase: ")
		defer clear(again)
		if err != nil {
			return err
		}
		if len(passphrase) == 0 || string(again) != string(passphrase) {
			return errors.New("the passphrases are empty or differ; nothing was written")
		}
	}
	if err := Export(c.ctx, c.owner, c.ref, path, passphrase); err != nil {
		return err
	}
	if passphrase == nil {
		fmt.Fprintln(c.notes, "WARNING: the file is not encrypted. Everybody who can read it can use the credential.")
	}
	return c.say("Exported " + c.ref.String() + ".")
}

func (c *command) list() error {
	state, _, err := jackcmd.State(c.ctx, c.owner)
	if err != nil {
		return err
	}
	var rows []string
	row := func(kind, name, detail string) { rows = append(rows, kind+"\t"+name+"\t"+detail) }
	names := map[string]string{"": "global"}
	for _, server := range state.Servers {
		names[server.ID] = "server " + server.Name
		for _, account := range server.Accounts {
			row(SSH, server.Name+"/"+account.Name, account.Authentication+" for "+account.User+"@"+server.Address+", usage "+account.Usage)
		}
	}
	for _, secret := range state.Secrets {
		detail := names[secret.ServerID]
		if secret.Ref != "" {
			detail += ", no value: it was in the removed application store, set it again"
		}
		row(Secret, secret.Name, detail)
	}
	remote := map[string]string{}
	for _, server := range state.RemoteMCP.Servers {
		remote[server.ID] = server.Name
	}
	signed := map[string]string{}
	for _, binding := range state.RemoteMCP.JackBindings {
		signed[binding.AccountID] = "key " + binding.UserKID
		if binding.URL != "" {
			signed[binding.AccountID] += " at " + binding.URL
		} else {
			signed[binding.AccountID] += fmt.Sprintf(" through SSH %s/%s port %d", strings.TrimPrefix(names[binding.SSHServerID], "server "), binding.SSHAccount, binding.Port)
		}
		signed[binding.AccountID] += ", encryption " + mcpdirectory.EncryptionMode(binding.Encryption)
	}
	for _, account := range state.RemoteMCP.Accounts {
		if detail, ok := signed[account.ID]; ok {
			row(Jack, remote[account.ServerID]+"/"+account.Name, detail)
		} else {
			row(MCP, remote[account.ServerID]+"/"+account.Name, account.Authentication)
		}
	}
	sort.Strings(rows)
	table := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(table, row)
	}
	return table.Flush()
}
