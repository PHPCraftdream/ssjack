package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/broker"
	"github.com/PHPCraftdream/ssjack/internal/declarativeslice"
	"github.com/PHPCraftdream/ssjack/internal/enrollment"
	"github.com/PHPCraftdream/ssjack/internal/hooks"
	"github.com/PHPCraftdream/ssjack/internal/lifelog"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpjson"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/uiplugin"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

type OutputSetup func(*outputguard.Snapshot) error

type Options struct {
	Root          string
	Mode          broker.Mode
	Executable    string
	Command       []string
	BootstrapTTL  time.Duration
	Handler       broker.Handler
	Metadata      *enrollment.Metadata
	Policy        *enrollment.Policy
	Identity      *enrollment.Snapshot
	Synthetic     *declarativeslice.Session
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	RemoteMCP     string
	PrepareOutput OutputSetup
}

func Environment(base []string, bootstrap broker.Bootstrap, executable string) []string {
	out := make([]string, 0, len(base)+5)
	path := ""
	for _, item := range base {
		name, value, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(name, broker.EnvToken), strings.EqualFold(name, broker.EnvFile),
			strings.EqualFold(name, broker.EnvSession), strings.EqualFold(name, broker.EnvEndpoint), strings.EqualFold(name, broker.EnvPin), strings.EqualFold(name, mcpchannel.Env), strings.EqualFold(name, lifelog.Env),
			strings.EqualFold(name, "SSJACK_APP_ENDPOINT"), strings.EqualFold(name, "SSJACK_APP_TOKEN"), strings.EqualFold(name, "SSJACK_APP_CERTIFICATE_SHA256"), strings.EqualFold(name, "SSJACK_VAULT_PASSWORD"):
			continue
		case strings.EqualFold(name, "PATH"):
			path = value
		default:
			out = append(out, item)
		}
	}
	out = append(out, "PATH="+filepath.Dir(executable)+string(os.PathListSeparator)+path)
	return platformEnvironment(append(out, broker.EnvToken+"="+bootstrap.Token, broker.EnvSession+"="+bootstrap.Session,
		broker.EnvEndpoint+"="+bootstrap.Endpoint, broker.EnvPin+"="+bootstrap.Pin))
}

func ValidateMCP(root string) error {
	file, err := os.Open(filepath.Join(root, ".mcp.json"))
	if err != nil {
		return errors.New("MCP bridge requires a readable fixed .mcp.json")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil || len(data) > 64<<10 {
		return errors.New("MCP bridge requires a readable fixed .mcp.json")
	}
	decoded, err := mcpjson.Decode(data, 64*1024, 16, 4096)
	config, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return errors.New("MCP bridge refuses invalid fixed .mcp.json")
	}
	for key := range config {
		if strings.EqualFold(key, "mcpServers") && key != "mcpServers" {
			return errors.New("MCP bridge refuses ambiguous server map fields")
		}
	}
	servers, ok := config["mcpServers"].(map[string]any)
	if !ok {
		return errors.New("MCP bridge refuses invalid fixed .mcp.json")
	}
	for key := range servers {
		if strings.EqualFold(key, "ssjack") && key != "ssjack" {
			return errors.New("MCP bridge refuses ambiguous ssjack entry fields")
		}
	}
	entry, ok := servers["ssjack"].(map[string]any)
	if !ok {
		return errors.New("MCP bridge requires a literal ssjack stdio entry in fixed .mcp.json")
	}
	for key := range entry {
		lower := strings.ToLower(key)
		if key != lower && (lower == "type" || lower == "command" || lower == "args" || lower == "env" || lower == "cwd") {
			return errors.New("MCP bridge refuses ambiguous ssjack configuration fields")
		}
	}
	command, commandOK := entry["command"].(string)
	args, argsOK := entry["args"].([]any)
	typeValue, hasType := entry["type"]
	_, hasEnv := entry["env"]
	_, hasCwd := entry["cwd"]
	if !commandOK || command != "ssjack" || (hasType && typeValue != "stdio") || !argsOK || len(args) != 1 || args[0] != "mcp" || hasEnv || hasCwd {
		return errors.New("MCP bridge requires command=ssjack, args=[mcp], optional type=stdio, and no env or cwd")
	}
	return nil
}

func EnsureMCP(root string) error {
	entry := map[string]any{"type": "stdio", "command": "ssjack", "args": []string{"mcp"}}
	path := filepath.Join(root, ".mcp.json")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if os.IsExist(err) {
		if validateErr := ValidateMCP(root); validateErr != nil {
			return errors.New("existing .mcp.json was not changed: add an ssjack stdio server with command=ssjack and args=[mcp]")
		}
		return nil
	}
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(map[string]any{"mcpServers": map[string]any{"ssjack": entry}})
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func Run(ctx context.Context, opts Options) (int, error) {
	if opts.Mode == "" {
		opts.Mode = broker.ModeFull
	}
	if err := validateRemoteMCP(opts.Mode, opts.RemoteMCP); err != nil {
		return 1, err
	}
	if opts.Synthetic != nil && (opts.Mode != broker.ModeDeclarative || opts.Metadata != nil || opts.Policy != nil || opts.Identity != nil || opts.Handler != nil) {
		return 1, errors.New("synthetic session cannot be combined with enrollment identity or policy")
	}
	if opts.Metadata != nil && opts.Mode != broker.ModeDeclarative {
		return 1, errors.New("enrollment metadata is unavailable in full mode")
	}
	if opts.Policy != nil {
		if opts.Mode != broker.ModeDeclarative {
			return 1, errors.New("policy snapshot unavailable in full mode")
		}
		if opts.Metadata == nil {
			return 1, errors.New("policy snapshot requires enrollment metadata")
		}
		if opts.Policy.EnrollmentID() != opts.Metadata.EnrollmentID() || opts.Policy.DriverID() != opts.Metadata.DriverID() || opts.Policy.DriverProtocol() != opts.Metadata.DriverProtocol() {
			return 1, errors.New("policy snapshot identity mismatch")
		}
	}
	if opts.Identity != nil {
		if opts.Mode != broker.ModeDeclarative {
			return 1, errors.New("enrollment identity is unavailable in full mode")
		}
		if opts.Metadata == nil || opts.Policy == nil {
			return 1, errors.New("enrollment identity requires metadata and policy snapshots")
		}
		if opts.Identity.EnrollmentID() != opts.Metadata.EnrollmentID() || opts.Identity.DriverID() != opts.Metadata.DriverID() {
			return 1, errors.New("enrollment identity mismatch")
		}
	}
	if (opts.Handler == nil && opts.Mode != broker.ModeDeclarative && opts.Synthetic == nil) || len(opts.Command) == 0 || opts.BootstrapTTL <= 0 || (opts.Mode != broker.ModeFull && opts.Mode != broker.ModeDeclarative) {
		return 1, errors.New("missing harness or session parameters")
	}
	dispatch := broker.Dispatch(opts.Mode, opts.Handler)
	if opts.Synthetic != nil {
		var err error
		dispatch, err = broker.DispatchSynthetic(opts.Synthetic)
		if err != nil {
			return 1, err
		}
	} else if opts.Metadata != nil {
		var err error
		if opts.Identity != nil {
			dispatch, err = broker.DispatchIdentity(opts.Metadata, *opts.Policy, *opts.Identity)
		} else {
			dispatch, err = broker.DispatchEnrollment(opts.Metadata)
		}
		if err != nil {
			return 1, err
		}
		if opts.Policy != nil && opts.Identity == nil {
			dispatch, err = broker.DispatchPolicy(opts.Metadata, *opts.Policy)
			if err != nil {
				return 1, err
			}
		}
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return 1, err
	}
	if err := checkProjectRoot(root, opts.Executable); err != nil {
		return 1, err
	}
	session, err := wire.RandomToken()
	if err != nil {
		return 1, err
	}
	envToken, err := wire.RandomToken()
	if err != nil {
		return 1, err
	}
	tokenBytes := []byte(envToken)
	tokenSnapshot, err := outputguard.New([][]byte{tokenBytes})
	for i := range tokenBytes {
		tokenBytes[i] = 0
	}
	if err != nil {
		return 1, errors.New("MCP bootstrap output guard setup failed")
	}
	if opts.PrepareOutput != nil && opts.PrepareOutput(tokenSnapshot) != nil {
		return 1, errors.New("MCP bootstrap output guard setup failed")
	}
	if err := EnsureMCP(root); err != nil {
		return 1, err
	}
	pluginDirectory, err := uiplugin.Install(root)
	if err != nil {
		return 1, fmt.Errorf("failed to prepare ssjack UI: %w", err)
	}
	if err := hooks.RemoveDisplay(root); err != nil {
		return 1, err
	}
	// Secret-free lifecycle events of this keeper and of the bridge it launches.
	life := lifelog.New(lifelog.Path(root), "keeper", session)
	keeper, err := broker.ListenTraced(ctx, session, envToken, opts.BootstrapTTL, dispatch, life.Event)
	if err != nil {
		return 1, err
	}
	defer keeper.Close()
	bootstrap := broker.Bootstrap{Session: session, Endpoint: keeper.Endpoint(), Pin: keeper.Pin(), Token: envToken}
	command, err := harnessCommand(ctx, opts.Command)
	if err != nil {
		return 1, err
	}
	command.Dir = root
	command.Env = uiplugin.Environment(Environment(os.Environ(), bootstrap, opts.Executable), pluginDirectory)
	command.Env = append(mcpchannel.Environment(command.Env, opts.RemoteMCP), lifelog.Env+"="+lifelog.Path(root))
	command.Stdin, command.Stdout, command.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	if err := command.Start(); err != nil {
		return 1, fmt.Errorf("failed to start harness: %w", err)
	}
	life.Event("harness-start", "pid", strconv.Itoa(command.Process.Pid))
	err = command.Wait()
	life.Event("harness-exit", "code", strconv.Itoa(command.ProcessState.ExitCode()), "context", lifelog.Cause(ctx.Err()))
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 1, err
}
