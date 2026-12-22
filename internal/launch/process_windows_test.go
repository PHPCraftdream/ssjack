package launch

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/broker"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

func TestWindowsBatchHarness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "harness with spaces.cmd")
	if err := os.WriteFile(path, []byte("@echo off\r\necho %~1\r\nexit /b 7\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd, err := harnessCommand(context.Background(), []string{path, "-c"})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	err = cmd.Run()
	if err == nil || cmd.ProcessState.ExitCode() != 7 || !bytes.Contains(output.Bytes(), []byte("-c")) {
		t.Fatalf("incorrect batch launch: %q %v", output.String(), err)
	}
	for _, arg := range []string{"%PATH%", "!PATH!", "x&echo injected", "\"broken"} {
		if _, err := harnessCommand(context.Background(), []string{path, arg}); err == nil {
			t.Fatal("ambiguous batch argument was accepted")
		}
	}
}

func TestWindowsCommandInterpreterIgnoresSystemRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "harness.cmd")
	if err := os.WriteFile(path, []byte("@exit /b 0\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SystemRoot", "")
	cmd, err := harnessCommand(context.Background(), []string{path})
	if err != nil || !filepath.IsAbs(cmd.Path) {
		t.Fatalf("command interpreter path: %v", err)
	}
}

func TestWindowsHarnessEnvironmentDisablesCurrentDirectorySearch(t *testing.T) {
	env := Environment([]string{"nodefaultcurrentdirectoryinexepath=0", "PATH=original"}, broker.Bootstrap{}, `C:\bin\ssjack.exe`)
	var found []string
	for _, item := range env {
		if name, _, _ := strings.Cut(item, "="); strings.EqualFold(name, noCurrentDirectorySearch) {
			found = append(found, item)
		}
	}
	if len(found) != 1 || found[0] != "NoDefaultCurrentDirectoryInExePath=1" {
		t.Fatalf("current directory search guard: %q", found)
	}
}

func TestWindowsRefusesBridgeExecutableInProjectRoot(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssjack.exe", "SSJACK.CMD", "ssjack.bat", "ssjack.com"} {
		root := t.TempDir()
		planted := filepath.Join(root, name)
		if err := os.WriteFile(planted, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Run(context.Background(), Options{
			Root: root, Executable: executable, Command: []string{executable, "-test.run=^$"}, BootstrapTTL: time.Minute,
			Handler: func(context.Context, wire.Request) wire.Reply { return wire.Reply{OK: true} },
		})
		if !errors.Is(err, errProjectExecutable) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(root, ".mcp.json")); !os.IsNotExist(err) {
			t.Fatal("refused launch changed the project")
		}
		if err := checkProjectRoot(root, planted); err != nil {
			t.Fatalf("running ssjack in the project root was refused: %v", err)
		}
	}
}
