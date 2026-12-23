// Package ownercmd implements the owner CLI command surface.
package ownercmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/creds"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerrotatecli"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
)

func Run(ctx context.Context, flags *flag.FlagSet, path, server, account string, args []string) (int, error) {
	if len(args) > 0 && args[0] == "rotate-key" {
		if flags == nil {
			return 1, ownercommand.ErrArguments
		}
		invalid := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "vault" && f.Name != "server" && f.Name != "account" {
				invalid = true
			}
		})
		if invalid {
			return 1, ownercommand.ErrArguments
		}
		startupPasswordSupplied := ctx != nil && startup.Supplied(ctx)
		return ownerrotatecli.Run(ctx, path, server, account, args, startupPasswordSupplied, terminal.Secret)
	}
	invalid := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name != "vault" && f.Name != "server" && f.Name != "account" && f.Name != "vault-password" {
			invalid = true
		}
	})
	if invalid {
		return 1, ownercommand.ErrArguments
	}
	request, err := ownercommand.Parse(args, server, account)
	if err != nil {
		return 1, err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 1, errors.New("owner commands require a trusted input and output terminal")
	}
	if err := ctx.Err(); err != nil {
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
	model := ownertui.New(ctx, control.Backend())
	model.SetCredentialTools(creds.Menu{Owner: control})
	model.SetJackProvider(func(revision uint64) ownerjack.SSHProvider {
		return control.JackProvider(revision)
	})
	err = model.ConfigureCommand(request)
	if err == nil {
		_, runErr := tea.NewProgram(model, tea.WithContext(ctx), tea.WithInput(os.Stdin), tea.WithOutput(os.Stdout)).Run()
		model.ClearInput()
		if notice := model.Notice(); notice != "" {
			fmt.Fprintln(os.Stderr, notice)
		}
		kid := model.TakeOrphanKID()
		commandErr := model.CommandResult()
		if kid != "" {
			var existing ownercommand.SafeKIDError
			if !errors.As(commandErr, &existing) || existing.KID == "" {
				commandErr = ownercommand.SafeKIDError{KID: kid, Cancelled: true}
			}
		}
		if runErr != nil {
			var existing ownercommand.SafeKIDError
			if errors.As(commandErr, &existing) && existing.KID != "" {
				err = commandErr
			} else {
				err = ownercommand.ErrOperation
			}
		} else {
			err = commandErr
		}
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if closeErr := control.Close(closeCtx); closeErr != nil && err == nil {
		return 1, ownercommand.ErrOperation
	}
	if err != nil {
		return 1, err
	}
	fmt.Fprintln(os.Stdout, "Owner command completed; encrypted persistence confirmed.")
	return 0, nil
}
