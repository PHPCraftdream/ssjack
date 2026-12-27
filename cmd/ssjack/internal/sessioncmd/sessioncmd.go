// Package sessioncmd implements "ssjack session": the owner changes the remote
// MCP connections of the session that is running.
package sessioncmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
)

var (
	ErrArguments = errors.New("usage: ssjack session list | attach|detach --server NAME --account NAME; see ssjack help session")
	errNoSession = errors.New("no running session keeps this database open; start one with ssjack run")
	// The keeper answers an unknown command like a broken one.
	errRefused = errors.New("the running session did not take the command; a session started by an older ssjack has to be restarted")
)

type request struct{ action, server, account string }

func parse(args []string, server, account string) (request, error) {
	if len(args) == 0 {
		return request{}, ErrArguments
	}
	r := request{action: args[0]}
	options := flag.NewFlagSet("session", flag.ContinueOnError)
	options.SetOutput(io.Discard)
	options.StringVar(&r.server, "server", server, "")
	options.StringVar(&r.account, "account", account, "")
	if options.Parse(args[1:]) != nil || options.NArg() != 0 {
		return request{}, ErrArguments
	}
	switch r.action {
	case "list":
		if r.server != "" || r.account != "" {
			return request{}, ErrArguments
		}
	case "attach", "detach":
		if r.server == "" || r.account == "" {
			return request{}, ErrArguments
		}
	default:
		return request{}, ErrArguments
	}
	return r, nil
}

// Run takes the database password like the other owner commands.
func Run(ctx context.Context, flags *flag.FlagSet, path, server, account string, args []string) (int, error) {
	invalid := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "vault", "server", "account", "vault-password":
		default:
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
	err = run(ctx, control, r, os.Stdout)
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

type session interface {
	Session(ctx context.Context, action, accountID string) ([]string, mcpdirectory.Metadata, error)
}

func run(ctx context.Context, control session, r request, out io.Writer) error {
	used, directory, err := control.Session(ctx, "list", "")
	if err != nil {
		return explain(err)
	}
	if r.action == "list" {
		list(out, directory, used)
		return nil
	}
	accountID, ok := find(directory, r.server, r.account)
	if !ok {
		return fmt.Errorf("the database has no enabled remote MCP connection %s/%s", r.server, r.account)
	}
	switch attached := slices.Contains(used, accountID); {
	case r.action == "attach" && attached:
		return fmt.Errorf("%s/%s is already attached", r.server, r.account)
	case r.action == "detach" && !attached:
		return fmt.Errorf("%s/%s is not attached", r.server, r.account)
	}
	if _, _, err := control.Session(ctx, r.action, accountID); err != nil {
		if errors.Is(err, ownerdb.ErrConnection) && r.action == "attach" {
			return fmt.Errorf("%s/%s was not attached: the server did not answer or refused the key, or the session had 16 connections already", r.server, r.account)
		}
		return explain(err)
	}
	if r.action == "attach" {
		fmt.Fprintf(out, "%s/%s is attached; its tools appear in the running session\n", r.server, r.account)
	} else {
		fmt.Fprintf(out, "%s/%s is detached\n", r.server, r.account)
	}
	return nil
}

func explain(err error) error {
	switch {
	case errors.Is(err, ownerdb.ErrNoSession):
		return errNoSession
	case errors.Is(err, ownerdb.ErrPending):
		return errors.New("the database is busy; try again")
	}
	return errRefused
}

// find returns the account id of an enabled connection.
func find(directory mcpdirectory.Metadata, server, account string) (string, bool) {
	for _, s := range directory.Servers {
		if s.Name != server || !s.Enabled {
			continue
		}
		for _, a := range directory.Accounts {
			if a.ServerID == s.ID && a.Name == account && a.Enabled {
				return a.ID, true
			}
		}
	}
	return "", false
}

func list(out io.Writer, directory mcpdirectory.Metadata, used []string) {
	var lines []string
	for _, a := range directory.Accounts {
		for _, s := range directory.Servers {
			if s.ID != a.ServerID || !s.Enabled || !a.Enabled {
				continue
			}
			state := "off"
			if slices.Contains(used, a.ID) {
				state = "on "
			}
			lines = append(lines, state+" "+s.Name+"/"+a.Name)
		}
	}
	slices.SortFunc(lines, func(a, b string) int { return slices.Compare([]byte(a[4:]), []byte(b[4:])) })
	if len(lines) == 0 {
		fmt.Fprintln(out, "the database has no remote MCP connections")
	}
	for _, line := range lines {
		fmt.Fprintln(out, line)
	}
}
