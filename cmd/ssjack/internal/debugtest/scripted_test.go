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
