package launchguard_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
)

const environHelper = "SSJACK_TEST_ENVIRON_HELPER"

// The helper runs in its own process: the dumpable flag is process-wide.
func TestStartupPasswordProcessIsNotDumpable(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv(environHelper) == "1" {
		if code, err := cli.Run(context.Background(), []string{"help"}); code != 0 || err != nil {
			t.Fatalf("help: %d %v", code, err)
		}
		dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		// The sealed-driver launch path must survive the restriction.
		program, err := os.Open(executable)
		if err != nil {
			t.Fatal(err)
		}
		defer program.Close()
		child := exec.Command("/proc/self/fd/3", "-test.run=^$")
		child.ExtraFiles = []*os.File{program}
		if err := child.Run(); err != nil {
			t.Fatalf("descriptor exec: %v", err)
		}
		fmt.Printf("\ndumpable=%d\n", dumpable)
		return
	}
	for _, tc := range []struct {
		name    string
		present bool
		want    string
	}{{"with password", true, "dumpable=0\n"}, {"without password", false, "dumpable=1\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, "-test.run=^TestStartupPasswordProcessIsNotDumpable$")
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, startupsecret.Environment+"=") {
					command.Env = append(command.Env, entry)
				}
			}
			command.Env = append(command.Env, environHelper+"=1")
			if tc.present {
				command.Env = append(command.Env, startupsecret.Environment+"=synthetic-environment")
			}
			output, err := command.CombinedOutput()
			if err != nil || !strings.Contains(string(output), tc.want) {
				t.Fatalf("helper: %v %q", err, output)
			}
		})
	}
}
