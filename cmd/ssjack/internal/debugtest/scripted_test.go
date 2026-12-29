package debugtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/internal/debugmode"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
)

const password = "synthetic-debug-passphrase"

// run executes the CLI with a piped standard input.
func run(t *testing.T, input string, args ...string) error {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := writer.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = reader
	defer func() { os.Stdin = previous }()
	t.Setenv(debugmode.Switch, "true")
	code, err := cli.Run(context.Background(), args)
	if (code == 0) != (err == nil) {
		t.Fatalf("exit code %d does not match error %v", code, err)
	}
	return err
}

func writeKeys(t *testing.T, directory string) (private, public string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	private, public = filepath.Join(directory, "client"), filepath.Join(directory, "server.pub")
	if err := os.WriteFile(private, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(public, ssh.MarshalAuthorizedKey(host), 0600); err != nil {
		t.Fatal(err)
	}
	return private, public
}

func TestVaultScriptedModeFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance is CI-only")
	}
	t.Cleanup(func() { _, _ = debugmode.Consume(nil) })
	directory := t.TempDir()
	private, public := writeKeys(t, directory)
	database := filepath.Join(directory, "test.ssjack.ktav")
	option := debugmode.Option + "=" + password
	answers := strings.Join([]string{"127.0.0.1:2222", "debug", private, public, "agent", ""}, "\n")

	if err := run(t, answers, "--vault", database, "vault", "init"); err == nil {
		t.Fatal("a database was created without a terminal or the debug option")
	}
	if err := run(t, answers, option, "--vault", database, "vault", "init"); err != nil {
		t.Fatalf("scripted init failed: %v", err)
	}
	if err := run(t, "", option, "--vault", database, "list"); err != nil {
		t.Fatalf("debug password did not unlock the database: %v", err)
	}
	if err := run(t, "", debugmode.Option+"=synthetic-wrong-value", "--vault", database, "list"); err == nil {
		t.Fatal("a wrong debug password unlocked the database")
	}
}

const (
	harnessReport = "SSJACK_DEBUGTEST_HARNESS_REPORT"
	otherPassword = "synthetic-debug-other-value"
)

// TestVaultHarnessChild is the harness of TestVaultHarnessGetsNoPasswordFullProfile:
// it reports what of its arguments and environment tells the database password.
func TestVaultHarnessChild(t *testing.T) {
	report := os.Getenv(harnessReport)
	if report == "" {
		t.Skip("harness child only")
	}
	found := "clean"
	for _, entry := range append(os.Environ(), os.Args...) {
		name, _, _ := strings.Cut(entry, "=")
		if strings.Contains(entry, password) || strings.Contains(entry, otherPassword) ||
			strings.EqualFold(name, startupsecret.Environment) || strings.EqualFold(name, "--vault-password") || strings.EqualFold(name, debugmode.Option) {
			found = "leaked: " + name // never the value
		}
	}
	if err := os.WriteFile(report, []byte(found), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestVaultHarnessGetsNoPasswordFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance is CI-only")
	}
	t.Cleanup(func() { _, _ = debugmode.Consume(nil) })
	directory := t.TempDir()
	t.Chdir(directory) // a start writes its registration here
	private, public := writeKeys(t, directory)
	database := filepath.Join(directory, "test.ssjack.ktav")
	debug := debugmode.Option + "=" + password
	answers := strings.Join([]string{"127.0.0.1:2222", "debug", private, public, "agent", ""}, "\n")
	if err := run(t, answers, debug, "--vault", database, "vault", "init"); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := []string{"--vault", database, "--server", "main", "--account", "main", "run", executable, "-test.run=^TestVaultHarnessChild$"}
	const supplied = "WARNING: vault password supplied through argv/environment"
	for _, c := range []struct {
		name, environment, warning string
		options                    []string
	}{
		{"environment", password, supplied, nil},
		{"argument", otherPassword, supplied, []string{"--vault-password", password}},
		{"debug", "", strings.TrimSpace(debugmode.Warning), []string{debug}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _ = debugmode.Consume(nil)
			report := filepath.Join(t.TempDir(), "report")
			t.Setenv(harnessReport, report)
			if c.environment != "" {
				t.Setenv(startupsecret.Environment, c.environment)
			}
			shown, err := os.Create(filepath.Join(t.TempDir(), "output"))
			if err != nil {
				t.Fatal(err)
			}
			defer shown.Close()
			stdout, stderr := os.Stdout, os.Stderr
			os.Stdout, os.Stderr = shown, shown
			runErr := run(t, "", append(c.options, start...)...)
			os.Stdout, os.Stderr = stdout, stderr
			output, err := os.ReadFile(shown.Name())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(output), password) || strings.Contains(string(output), otherPassword) {
				t.Fatal("the start showed a password")
			}
			if runErr != nil || strings.Count(string(output), c.warning) != 1 {
				t.Fatalf("start: %v, output %q", runErr, output)
			}
			if got, err := os.ReadFile(report); err != nil || string(got) != "clean" {
				t.Fatalf("harness: %q %v", got, err)
			}
		})
	}
}
