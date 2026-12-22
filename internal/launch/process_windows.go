package launch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const noCurrentDirectorySearch = "NoDefaultCurrentDirectoryInExePath"

var errProjectExecutable = errors.New("project root contains an ssjack executable that could replace the MCP bridge; remove or rename it")

// platformEnvironment stops cmd.exe and children from searching the project first.
func platformEnvironment(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, item := range env {
		if name, _, _ := strings.Cut(item, "="); !strings.EqualFold(name, noCurrentDirectorySearch) {
			out = append(out, item)
		}
	}
	return append(out, noCurrentDirectorySearch+"=1")
}

// checkProjectRoot refuses a planted bridge unless it is the running ssjack.
func checkProjectRoot(root, executable string) error {
	running, runningErr := os.Stat(executable)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
		candidate := filepath.Join(root, "ssjack"+ext)
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			continue
		}
		info, err := os.Stat(candidate)
		if err == nil && (info.IsDir() || runningErr == nil && os.SameFile(info, running)) {
			continue
		}
		return errProjectExecutable
	}
	return nil
}

func harnessCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	path, err := exec.LookPath(args[0])
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".cmd" && ext != ".bat" {
		return exec.CommandContext(ctx, path, args[1:]...), nil
	}
	// Batch files require cmd; reject ambiguous shell arguments.
	parts := append([]string{path}, args[1:]...)
	for i, part := range parts {
		if strings.ContainsAny(part, "\"%!&|<>^\r\n") {
			return nil, errors.New("these arguments require a native harness executable rather than .cmd/.bat")
		}
		parts[i] = "\"" + part + "\""
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, errors.New("cannot locate the Windows command interpreter")
	}
	shell := filepath.Join(system, "cmd.exe")
	cmd := exec.CommandContext(ctx, shell)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: syscall.EscapeArg(shell) + " /d /s /c \"" + strings.Join(parts, " ") + "\""}
	return cmd, nil
}
