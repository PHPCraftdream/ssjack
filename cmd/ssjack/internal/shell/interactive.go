package shell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/creds"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/remote"
)

const ownerControlMessage = "Owner control could not be opened. The keeper may run a different ssjack protocol version, vault credentials may be invalid, or the owner connection/setup may be unavailable. Restart keeper and client from the same build; verify vault credentials and owner-channel setup."

func ownerControlOpenError() error { return errors.New(ownerControlMessage) }

func RunInteractive(ctx context.Context, path, server, account string) (int, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 1, errors.New("--interactive requires a trusted input and output terminal")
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
		return 1, ownerControlOpenError()
	}
	defer control.Detach()
	model := ownertui.New(ctx, control.Backend())
	model.SetCredentialTools(creds.Menu{Owner: control})
	model.SetJackProvider(func(revision uint64) ownerjack.SSHProvider {
		return control.JackProvider(revision)
	})
	if err := model.Select(server, account); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if closeErr := control.Close(closeCtx); closeErr != nil {
			return 1, errors.New("named selection failed; inspect the saved owner database and pending recovery")
		}
		return 1, err
	}
	var runErr, inputErr error
	for {
		_, runErr = tea.NewProgram(model, tea.WithContext(ctx), tea.WithInput(os.Stdin), tea.WithOutput(os.Stdout)).Run()
		model.ClearInput()
		if kid := model.TakeOrphanKID(); kid != "" {
			fmt.Fprintln(os.Stderr, "MCP-JACK enrollment may remain at the gateway (KID "+kid+"); ask the gateway administrator to remove it.")
		}
		connection, requested := model.TakeConnection()
		if runErr != nil || ctx.Err() != nil || !requested {
			break
		}
		config, address, err := control.HumanSSH(ctx, connection)
		if err != nil {
			model.Connected(1, err)
			continue
		}
		code, err := runShell(ctx, config, address)
		resume, fatal := shellOutcome(code, err)
		if !resume {
			inputErr = fatal
			break
		}
		model.Connected(code, err)
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := control.Close(closeCtx); err != nil {
		return 1, errors.New("owner editor stopped with unsaved or unresolved changes; reopen the encrypted database and inspect pending recovery")
	}
	if inputErr != nil {
		return 1, inputErr
	}
	if runErr != nil {
		return 1, errors.New("owner terminal editor stopped unexpectedly")
	}
	return 0, nil
}

func shellOutcome(_ int, err error) (resume bool, fatal error) {
	if errors.Is(err, remote.ErrInputNotReleased) {
		return false, errors.New("terminal input could not be released after the SSH session; restart ssjack (the database was closed safely)")
	}
	return true, nil
}
