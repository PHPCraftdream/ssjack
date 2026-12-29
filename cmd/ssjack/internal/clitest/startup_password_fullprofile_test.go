package clitest

import (
	"bytes"
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/cli"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func TestVaultStartupPasswordFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance is CI-only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	password := []byte("synthetic-startup-vault-password")
	defer clear(password)
	path := filepath.Join(t.TempDir(), "directory.ktav")
	v := vault.NewDirectory()
	defer v.Close()
	if err := vault.CreateWithRecords(ctx, path, v, password); err != nil {
		t.Fatal("cannot create synthetic full-profile database")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"environment", "argument-override", "wrong-password", "wrong-argument"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"--vault", path, "list"}
			environment := string(password)
			if mode == "argument-override" {
				environment = "synthetic-wrong-environment"
				args = []string{"--vault", path, "--vault-password", string(password), "list"}
			} else if mode == "wrong-password" {
				environment = "synthetic-wrong-password"
			} else if mode == "wrong-argument" {
				// The right password in the environment does not save a wrong argument.
				args = []string{"--vault", path, "--vault-password", "synthetic-wrong-argument", "list"}
			}
			wrong := strings.HasPrefix(mode, "wrong-")
			t.Setenv(startupsecret.Environment, environment)
			code, runErr, output := captureStartup(t, func() (int, error) { return cli.Run(ctx, args) })
			if wrong != (code != 0 || runErr != nil) {
				t.Fatal("startup source failed real database authentication or accepted a wrong password")
			}
			if strings.Count(output, "WARNING: vault password supplied through argv/environment") != 1 {
				t.Fatal("startup did not warn exactly once")
			}
			for _, secret := range []string{string(password), environment, "synthetic-wrong-argument"} {
				if strings.Contains(output, secret) || (runErr != nil && strings.Contains(runErr.Error(), secret)) {
					t.Fatal("startup output exposed a password")
				}
			}
			if _, present := os.LookupEnv(startupsecret.Environment); present {
				t.Fatal("startup retained the environment password")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("read-only startup changed ciphertext")
			}
		})
	}
}

// TestVaultDoctorFullProfile: doctor reports through the CLI, changes no file and
// shows no password.
func TestVaultDoctorFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF acceptance is CI-only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	const password = "synthetic-doctor-vault-password"
	root := t.TempDir()
	t.Chdir(root)
	path := filepath.Join(root, "directory.ktav")
	v := vault.NewDirectory()
	defer v.Close()
	if err := vault.CreateWithRecords(ctx, path, v, []byte(password)); err != nil {
		t.Fatal(err)
	}
	files := func() map[string]string {
		t.Helper()
		found := map[string]string{}
		if err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				found[name] = "directory"
				return err
			}
			data, err := os.ReadFile(name)
			found[name] = string(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	before := files()
	for _, c := range []struct {
		password string
		code     int
	}{{password, 0}, {"synthetic-wrong-password", 1}} {
		t.Setenv(startupsecret.Environment, c.password)
		code, err, output := captureStartup(t, func() (int, error) { return cli.Run(ctx, []string{"--vault", path, "doctor"}) })
		if code != c.code || (err == nil) != (c.code == 0) {
			t.Fatalf("doctor: %d %v", code, err)
		}
		for _, finding := range []string{"vault permissions", "MCP registration", "UI assets"} {
			if !strings.Contains(output, finding) {
				t.Fatalf("doctor said nothing about %s: %q", finding, output)
			}
		}
		if strings.Contains(output, "OK vault integrity") != (c.code == 0) || strings.Contains(output, c.password) {
			t.Fatalf("doctor output: %q", output)
		}
		if !maps.Equal(before, files()) {
			t.Fatal("doctor changed the project")
		}
	}
}

func captureStartup(t *testing.T, call func() (int, error)) (int, error, string) {
	t.Helper()
	input, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = input, writer, writer
	defer func() { os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr }()
	code, runErr := call()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(io.LimitReader(reader, 8193))
	if err != nil || len(output) > 8192 {
		t.Fatal("unexpected startup output")
	}
	return code, runErr, string(output)
}
