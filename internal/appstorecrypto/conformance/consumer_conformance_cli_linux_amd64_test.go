//go:build linux && amd64

// Package conformance runs the consumer conformance kit against a supplied consumer.
package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/appstorecrypto"
	"github.com/PHPCraftdream/ssjack/internal/appstorecrypto/connectedkit"
	"github.com/PHPCraftdream/ssjack/internal/apptransport"
	"github.com/PHPCraftdream/ssjack/internal/declarativeauthority"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/remote"
)

// The consumer conformance kit drives an externally supplied consumer command
// through the real keeper grants, adapter, pinned transport and SSH target.
// docs/CONSUMER-CONFORMANCE.md defines the contract; this file owns the
// configuration surface and the consumer process runner.
const (
	consumerGate        = "SSJACK_CONSUMER_CONFORMANCE"
	consumerTextChild   = "SSJACK_CONSUMER_TEXT_CHILD"
	consumerStreamChild = "SSJACK_CONSUMER_STREAM_CHILD"

	consumerCommandEnv = "SSJACK_CONSUMER_COMMAND"
	consumerArgsEnv    = "SSJACK_CONSUMER_ARGS"
	consumerDeployEnv  = "SSJACK_CONSUMER_DEPLOY_NAME"
	consumerBackupEnv  = "SSJACK_CONSUMER_BACKUP_NAME"
	consumerWorkdirEnv = "SSJACK_CONSUMER_WORKDIR"
	consumerEnvEnv     = "SSJACK_CONSUMER_ENV"

	consumerProfile = "pair-target"
)

var (
	consumerConfigEnv   = []string{consumerCommandEnv, consumerArgsEnv, consumerDeployEnv, consumerBackupEnv, consumerWorkdirEnv, consumerEnvEnv}
	consumerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	consumerVarPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	consumerFixedEnv    = map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true}
)

// consumerT is the subset of testing.T the kit's helpers use. The negative
// controls implement it to capture a failure instead of failing their own test.
type consumerT interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Error(args ...any)
	TempDir() string
}

type consumerConfig struct {
	command string
	args    []string
	deploy  string
	backup  string
	workdir string
	env     []string
}

// loadConsumerConfig validates the SSJACK_CONSUMER_* settings and fails the
// test on any missing or malformed value; a requested kit never skips.
func loadConsumerConfig(t consumerT) consumerConfig {
	t.Helper()
	config := consumerConfig{command: os.Getenv(consumerCommandEnv), deploy: "deploy-text", backup: "backup-text"}
	info, err := os.Stat(config.command)
	if !filepath.IsAbs(config.command) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s must name an absolute executable file reachable by the unprivileged user (%v)", consumerCommandEnv, err)
	}
	if raw := os.Getenv(consumerArgsEnv); raw != "" {
		if err := json.Unmarshal([]byte(raw), &config.args); err != nil {
			t.Fatalf("%s must be a JSON array of strings", consumerArgsEnv)
		}
	}
	for variable, target := range map[string]*string{consumerDeployEnv: &config.deploy, consumerBackupEnv: &config.backup} {
		if value := os.Getenv(variable); value != "" {
			if !consumerNamePattern.MatchString(value) {
				t.Fatalf("%s is not a valid subcommand name", variable)
			}
			*target = value
		}
	}
	if config.deploy == config.backup {
		t.Fatal("deploy and backup subcommand names must differ")
	}
	if config.workdir = os.Getenv(consumerWorkdirEnv); config.workdir != "" {
		info, err := os.Stat(config.workdir)
		if !filepath.IsAbs(config.workdir) || err != nil || !info.IsDir() {
			t.Fatalf("%s must name an absolute directory", consumerWorkdirEnv)
		}
	}
	if raw := os.Getenv(consumerEnvEnv); raw != "" {
		var extra map[string]string
		if err := json.Unmarshal([]byte(raw), &extra); err != nil {
			t.Fatalf("%s must be a JSON object of strings", consumerEnvEnv)
		}
		for name, value := range extra {
			if !consumerVarPattern.MatchString(name) || strings.HasPrefix(name, "SSJACK_") || consumerFixedEnv[name] {
				t.Fatalf("%s may not set %q", consumerEnvEnv, name)
			}
			config.env = append(config.env, name+"="+value)
		}
		sort.Strings(config.env)
	}
	return config
}

// consumerChildEnv is the minimal environment of the unprivileged test child;
// it forwards only the consumer configuration.
func consumerChildEnv(childVariable string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=/tmp", consumerGate + "=1", childVariable + "=1"}
	for _, name := range consumerConfigEnv {
		if value := os.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

type consumerCLI struct {
	config       consumerConfig
	root         string
	templatePath string
	backupPath   string
}

func newConsumerCLI(t consumerT, template string) consumerCLI {
	t.Helper()
	root := t.TempDir()
	cli := consumerCLI{config: loadConsumerConfig(t), root: root, templatePath: filepath.Join(root, "template.txt"), backupPath: filepath.Join(root, "backup.txt")}
	if err := os.WriteFile(cli.templatePath, []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	return cli
}

func (cli consumerCLI) deploy(t consumerT, bootstrap *apptransport.Bootstrap, wantStatus string, success bool, args ...string) string {
	t.Helper()
	return cli.run(t, bootstrap, wantStatus, success, cli.config.deploy, args...)
}

func (cli consumerCLI) backup(t consumerT, bootstrap *apptransport.Bootstrap, wantStatus string, success bool, args ...string) string {
	t.Helper()
	return cli.run(t, bootstrap, wantStatus, success, cli.config.backup, args...)
}

// run executes the consumer once. With a bootstrap the consumer receives the
// launcher environment; without one it must refuse. wantStatus, when set,
// must appear as exactly one {"status":...} object on the output.
func (cli consumerCLI) run(t consumerT, bootstrap *apptransport.Bootstrap, wantStatus string, success bool, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	argv := append(append(append([]string(nil), cli.config.args...), name), args...)
	command := exec.CommandContext(ctx, cli.config.command, argv...)
	command.Dir = cli.root
	if cli.config.workdir != "" {
		command.Dir = cli.config.workdir
	}
	command.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + cli.root, "TMPDIR=/tmp", "LANG=C.UTF-8"}, cli.config.env...)
	if bootstrap != nil {
		command.Env = append(command.Env, "SSJACK_TEXT_LAUNCH=1", "SSJACK_TEXT_PROFILE="+consumerProfile, apptransport.EnvEndpoint+"="+bootstrap.Endpoint, apptransport.EnvToken+"="+bootstrap.Token, apptransport.EnvPin+"="+bootstrap.Pin)
	}
	log := &connectedkit.BoundedChildLog{}
	command.Stdout, command.Stderr = log, log
	err := command.Run()
	output := log.String()
	if bytes.Contains([]byte(output), []byte(connectedkit.PairShortSecret)) || log.Truncated() {
		t.Fatal("consumer output disclosed private data or exceeded diagnostic bounds")
	}
	if ctx.Err() != nil || (err == nil) != success {
		t.Fatalf("consumer completion mismatch: success=%t error=%v\n%s", success, err, output)
	}
	if wantStatus == "" {
		return ""
	}
	allowed := strings.Split(wantStatus, "|")
	var matched []string
	for _, line := range strings.Split(output, "\n") {
		var result map[string]any
		if json.Unmarshal([]byte(line), &result) != nil || len(result) != 1 {
			continue
		}
		if status, ok := result["status"].(string); ok && slices.Contains(allowed, status) {
			matched = append(matched, status)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("consumer did not emit exactly one expected status\n%s", output)
	}
	return matched[0]
}

// backupExisting runs a backup whose OUTPUT already exists. The contract
// allows two outcomes and nothing else: the consumer refuses before any remote
// read (withheld, zero reads) or the read was dispatched and exclusive
// publication failed (unknown, one read). Either way the existing output stays
// byte-for-byte intact. dispatched reports the remote reads seen since the
// scenario began.
func (cli consumerCLI) backupExisting(t consumerT, bootstrap *apptransport.Bootstrap, dispatched func() int, args ...string) {
	t.Helper()
	before, err := os.ReadFile(cli.backupPath)
	if err != nil {
		t.Fatal(err)
	}
	status := cli.backup(t, bootstrap, "unknown|withheld", false, args...)
	after, err := os.ReadFile(cli.backupPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing output was modified")
	}
	switch reads := dispatched(); {
	case reads == 0 && status == "withheld", reads == 1 && status == "unknown":
	default:
		t.Fatalf("existing output: status %q with %d remote reads", status, reads)
	}
}

// consumerUnselectedKnown is a guard value that no grant selects.
const consumerUnselectedKnown = "synthetic-unselected-known-value"

type consumerGuard = func(context.Context) (*outputguard.Snapshot, error)

func consumerKnownGuard(t *testing.T) consumerGuard {
	t.Helper()
	snapshot, err := outputguard.New([][]byte{[]byte(consumerUnselectedKnown)})
	if err != nil {
		t.Fatal(err)
	}
	return func(context.Context) (*outputguard.Snapshot, error) { return snapshot, nil }
}

func consumerFailingGuard(context.Context) (*outputguard.Snapshot, error) {
	return nil, outputguard.ErrGuard
}

// consumerGuardedBackups runs the refusals a backup consumer can observe. The
// source holds the hydrated document on entry.
func consumerGuardedBackups(t *testing.T, cli consumerCLI, target *connectedkit.PairTarget, serve func(*testing.T, declarativeauthority.TextAdapterGrant, consumerGuard) apptransport.Bootstrap, backup, optional declarativeauthority.TextAdapterGrant, hydrated, template string, extra ...string) {
	t.Helper()
	known := consumerKnownGuard(t)
	for _, test := range []struct {
		name, source, status string
		grant                declarativeauthority.TextAdapterGrant
		guard                consumerGuard
		reads                int32
	}{
		{"guarded-backup", hydrated, "received", backup, known, 1},
		{"unselected-known-value", hydrated + "extra=" + consumerUnselectedKnown + "\n", "unknown", backup, known, 1},
		{"guard-snapshot-failure", hydrated, "withheld", backup, consumerFailingGuard, 0},
		{"all-optional-without-match", "changed consumer state\n", "unknown", optional, known, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(target.Path, []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(cli.root, test.name+".txt")
			bootstrap := serve(t, test.grant, test.guard)
			before := target.Reads.Load()
			args := append([]string{"--file", target.Path, "--output", output, "--profile", test.grant.Profile}, extra...)
			cli.backup(t, &bootstrap, test.status, test.status == "received", args...)
			if target.Reads.Load()-before != test.reads {
				t.Fatal("unexpected number of source reads")
			}
			consumerAssertFile(t, target.Path, test.source)
			if test.status == "received" {
				consumerAssertFile(t, output, template)
			} else if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("a refused backup published output")
			}
		})
	}
}

func consumerServer(t *testing.T, installation *appstorecrypto.Installation, grant declarativeauthority.TextAdapterGrant, runner remote.StreamRunner, guards ...consumerGuard) apptransport.Bootstrap {
	t.Helper()
	ctx := context.Background()
	var adapter *appstorecrypto.TextAdapter
	var err error
	if grant.Mode == "reverse-copy-v1" {
		adapter, err = appstorecrypto.NewReverseTextAdapter(ctx, installation, grant.ID, grant.Profile, grant.CredentialSHA256, runner)
	} else {
		adapter, err = appstorecrypto.NewTextAdapter(ctx, installation, grant.ID, grant.Profile, grant.CredentialSHA256, runner)
	}
	if err != nil {
		t.Fatalf("construct approved adapter: %v", err)
	}
	for _, guard := range guards {
		adapter.SetOutputGuard(guard)
	}
	var server *apptransport.Server
	if grant.Mode == "reverse-copy-v1" {
		server, err = apptransport.ListenWithReverseTextAdapter(ctx, grant.Profile, runner, adapter)
	} else {
		server, err = apptransport.ListenWithTextAdapter(ctx, grant.Profile, runner, adapter)
	}
	if err != nil {
		_ = adapter.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.Close()
		_ = adapter.Close()
	})
	return server.Bootstrap()
}

func consumerAssertFile(t consumerT, path, expected string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != expected {
		t.Fatal("selected file differs from exact expected bytes")
	}
}

func consumerAssertOperatorFiles(t consumerT, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(connectedkit.PairShortSecret)) {
			t.Error("operator artifact contains hydrated data")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
