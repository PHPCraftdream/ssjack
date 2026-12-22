//go:build linux && amd64

package textadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/agent"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/appstore"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/appstorecrypto"
	"github.com/PHPCraftdream/ssjack/internal/apptransport"
	"github.com/PHPCraftdream/ssjack/internal/declarativeauthority"
	"github.com/PHPCraftdream/ssjack/internal/ownerresource"
	"github.com/PHPCraftdream/ssjack/internal/remote"
)

// Run dispatches one text-adapter subcommand.
func Run(ctx context.Context, vaultPath, profile string, args []string) (int, error) {
	if len(args) > 0 && args[0] == "register" {
		return registerTextAdapter(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "register-stream" {
		return registerTextAdapterMode(ctx, args[1:], "hydrate-stream-v2")
	}
	if len(args) > 0 && args[0] == "register-reverse-stream" {
		return registerTextAdapterMode(ctx, args[1:], "reverse-copy-stream-v2")
	}
	if len(args) > 0 && args[0] == "revoke-stream" {
		return revokeTextStreamAdapter(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "register-reverse" {
		return registerReverseTextAdapter(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "revoke" {
		return revokeTextAdapter(ctx, args[1:])
	}
	return runTextAdapter(ctx, vaultPath, profile, args)
}

func runTextAdapter(ctx context.Context, vaultPath, profile string, args []string) (code int, result error) {
	if profile == "" {
		profile = "main"
	}
	if len(args) > 0 && args[0] == "identity" {
		if len(args) != 1 || appstore.RejectBrokerEnv() != nil || os.Geteuid() <= 0 {
			return 1, errors.New("text-adapter identity requires an unlocked vault in a non-root terminal")
		}
		_, _, digest, err := readVaultTextCredential(ctx, vaultPath, profile)
		if err != nil {
			return 1, errors.New("cannot derive credential identity")
		}
		fmt.Fprintln(os.Stdout, digest)
		return 0, nil
	}
	streaming := len(args) > 0 && args[0] == "serve-stream"
	if len(args) < 3 || (args[0] != "serve" && !streaming) {
		return 1, errors.New("usage: ssjack [-p PROFILE] text-adapter serve|serve-stream GRANT_ID HARNESS [ARGS...] | identity")
	}
	if appstore.RejectBrokerEnv() != nil || os.Geteuid() <= 0 {
		return 1, errors.New("text adapter requires a non-root terminal outside broker sessions")
	}
	loaded, runner, profile, digest, err := openVaultTextCredential(ctx, vaultPath, profile)
	if err != nil {
		return 1, errors.New("cannot unlock text-adapter credential")
	}
	defer func() {
		if loaded != nil {
			loaded.Close()
		}
	}()
	grant, err := loadCLITextGrant(args[1], streaming)
	if err != nil || (streaming && grant.Mode != "hydrate-stream-v2" && grant.Mode != "reverse-copy-stream-v2") || grant.Profile != profile || grant.CredentialSHA256 != digest {
		return 1, errors.New("no matching active text-adapter grant")
	}
	if loaded.Version == 2 && loaded.OwnerStore != nil {
		owned := loaded
		loaded = nil
		return runOwnedTextAdapter(ctx, vaultPath, owned, ownerresource.TextRequest{Mode: grant.Mode, GrantID: args[1], Profile: profile, CredentialDigest: digest, Runner: runner}, args[2:])
	}
	var guard remote.GuardProvider
	if loaded.Version == 2 {
		owned := loaded
		loaded = nil
		owner, credentials, err := startTextOwner(ctx, vaultPath, owned)
		if credentials != nil {
			defer credentials.Finish(&code, &result)
		}
		if err != nil {
			return 1, err
		}
		guard = owner.OutputGuard
	} else {
		// A nil snapshot refuses reverse copies.
		snapshot, _ := loaded.LegacyOutputGuard(ctx, vaultPath)
		guard = agent.FixedOutputGuard(snapshot)
		loaded.Close()
		loaded = nil
	}
	installation, err := unlockTextInstallation(ctx, grant)
	if err != nil {
		return 1, err
	}
	defer installation.Close()
	if streaming {
		return runTextStreamHarness(ctx, installation, grant.Mode, args[1], profile, digest, runner, guard, args[2:])
	}
	var adapter *appstorecrypto.TextAdapter
	if grant.Mode == "reverse-copy-v1" {
		adapter, err = appstorecrypto.NewReverseTextAdapter(ctx, installation, args[1], profile, digest, runner)
	} else {
		adapter, err = appstorecrypto.NewTextAdapter(ctx, installation, args[1], profile, digest, runner)
	}
	if err != nil {
		return 1, errors.New("text-adapter grant validation failed")
	}
	defer adapter.Close()
	adapter.SetOutputGuard(guard)
	var server *apptransport.Server
	if grant.Mode == "reverse-copy-v1" {
		server, err = apptransport.ListenWithReverseTextAdapter(ctx, profile, runner, adapter)
	} else {
		server, err = apptransport.ListenWithTextAdapter(ctx, profile, runner, adapter)
	}
	if err != nil {
		return 1, err
	}
	defer server.Close()
	cmd := exec.CommandContext(ctx, args[2], args[3:]...)
	cmd.Env = apptransport.Environment(os.Environ(), server.Bootstrap())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err = cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func registerTextAdapter(ctx context.Context, args []string) (int, error) {
	return registerTextAdapterMode(ctx, args, "hydrate-v1")
}

func registerReverseTextAdapter(ctx context.Context, args []string) (int, error) {
	return registerTextAdapterMode(ctx, args, "reverse-copy-v1")
}

func registerTextAdapterMode(_ context.Context, args []string, mode string) (int, error) {
	if mode != "hydrate-v1" && mode != "reverse-copy-v1" && mode != "hydrate-stream-v2" && mode != "reverse-copy-stream-v2" {
		return 1, errors.New("invalid text-adapter mode")
	}
	if os.Geteuid() != 0 {
		return 1, errors.New("text-adapter registration requires root")
	}
	if appstore.RejectBrokerEnv() != nil {
		return 1, errors.New("registration is unavailable in broker sessions")
	}
	if len(args) != 0 {
		return 1, errors.New("registration metadata must be entered interactively")
	}
	var grant declarativeauthority.TextAdapterGrant
	read := func(label string) (string, error) {
		b, err := terminal.VisibleInput(label, false)
		if err != nil {
			return "", err
		}
		defer clear(b)
		return string(b), nil
	}
	var err error
	if grant.ID, err = read("New 16-byte base64url grant ID: "); err != nil {
		return 1, err
	}
	uid, err := read("Recipient UID: ")
	if err != nil {
		return 1, err
	}
	n, err := strconv.Atoi(uid)
	if err != nil {
		return 1, errors.New("invalid recipient UID")
	}
	grant.RecipientUID = n
	fields := []struct {
		label string
		dst   *string
	}{
		{"Absolute store path: ", &grant.StorePath},
		{"Installation SHA-256: ", &grant.InstallationSHA256},
		{"Encoded hash: ", &grant.EncodedHash},
		{"Profile: ", &grant.Profile},
		{"Credential identity SHA-256: ", &grant.CredentialSHA256},
		{"Exact command: ", &grant.Command},
		{"Exact absolute file: ", &grant.File},
		{"Expiry RFC3339 UTC: ", &grant.ExpiresAt},
	}
	for _, field := range fields {
		if *field.dst, err = read(field.label); err != nil {
			return 1, err
		}
	}
	dev, err := read("Directory device number: ")
	if err != nil {
		return 1, err
	}
	if grant.DirectoryDev, err = strconv.ParseUint(dev, 10, 64); err != nil {
		return 1, errors.New("invalid directory device number")
	}
	ino, err := read("Directory inode number: ")
	if err != nil {
		return 1, err
	}
	if grant.DirectoryIno, err = strconv.ParseUint(ino, 10, 64); err != nil {
		return 1, errors.New("invalid directory inode number")
	}
	countText, err := read("Reference count (1-16): ")
	if err != nil {
		return 1, err
	}
	count, err := strconv.Atoi(countText)
	if err != nil || count < 1 || count > 16 {
		return 1, errors.New("invalid reference count")
	}
	for i := 0; i < count; i++ {
		ref, readErr := read(fmt.Sprintf("Exact canonical placeholder %d/%d: ", i+1, count))
		if readErr != nil {
			return 1, readErr
		}
		grant.References = append(grant.References, ref)
	}
	grant.Mode = mode
	if mode == "hydrate-v1" || mode == "hydrate-stream-v2" {
		pin, pinErr := terminal.VisibleInput("Exact template SHA-256 (empty: the recipient chooses the template): ", true)
		if pinErr != nil {
			return 1, pinErr
		}
		grant.TemplateSHA256 = string(pin)
	} else {
		optional, optionalErr := terminal.VisibleInput("Optional reference numbers, comma-separated (empty: all are required): ", true)
		if optionalErr != nil {
			return 1, optionalErr
		}
		if grant.OptionalReferences, err = selectReferences(grant.References, string(optional)); err != nil {
			return 1, err
		}
	}
	validate := declarativeauthority.ValidateTextAdapterGrant
	registerGrant := declarativeauthority.RegisterTextAdapter
	if mode == "hydrate-stream-v2" || mode == "reverse-copy-stream-v2" {
		validate, registerGrant = declarativeauthority.ValidateTextStreamGrant, declarativeauthority.RegisterTextStream
	}
	if err = validate(grant, time.Now()); err != nil {
		return 1, errors.New("invalid grant metadata")
	}
	metadata, err := json.MarshalIndent(grant, "", "  ")
	if err != nil {
		return 1, errors.New("cannot display grant metadata")
	}
	fmt.Fprintln(os.Stderr, string(metadata))
	phrase := "APPROVE TEXT ADAPTER " + grant.ID
	if mode == "hydrate-stream-v2" {
		phrase = "APPROVE STREAM TEXT ADAPTER " + grant.ID
		fmt.Fprintln(os.Stderr, "Approve only the exact streamed target command/file and references, with finite 64 MiB bounds; no raw fallback or automatic retry is authorized.")
	}
	if mode == "reverse-copy-v1" {
		phrase = "APPROVE REVERSE TEXT COPY " + grant.ID
		fmt.Fprintln(os.Stderr, "Approve only the exact source command and file for a reference-only selected copy; raw fallback and live-file rewrites are not authorized.")
	}
	if mode == "reverse-copy-stream-v2" {
		phrase = "APPROVE REVERSE STREAM TEXT COPY " + grant.ID
		fmt.Fprintln(os.Stderr, "Approve only the exact streamed source command/file and references, with finite 64 MiB bounds; no raw fallback, source rewrite or automatic retry is authorized.")
	}
	for _, warning := range approvalWarnings(grant) {
		fmt.Fprintln(os.Stderr, warning)
	}
	fmt.Fprintln(os.Stderr, "Independently confirm the credential digest, file, command, and references before repeating the approval phrase.")
	if err = terminal.ConfirmVisibleValue("Type exact approval phrase", phrase); err != nil {
		return 1, err
	}
	if err = registerGrant(grant); err != nil {
		return 1, err
	}
	fmt.Fprintln(os.Stdout, grant.ID)
	return 0, nil
}

// selectReferences resolves 1-based numbers of the entered references.
func selectReferences(references []string, list string) ([]string, error) {
	if list == "" {
		return nil, nil
	}
	var selected []string
	for _, item := range strings.Split(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(item))
		if err != nil || n < 1 || n > len(references) || slices.Contains(selected, references[n-1]) {
			return nil, errors.New("invalid optional reference number")
		}
		selected = append(selected, references[n-1])
	}
	return selected, nil
}

// approvalWarnings names what this grant leaves to the recipient or the target.
func approvalWarnings(grant declarativeauthority.TextAdapterGrant) []string {
	if grant.Mode == "reverse-copy-v1" || grant.Mode == "reverse-copy-stream-v2" {
		if len(grant.OptionalReferences) == 0 {
			return nil
		}
		return []string{"WARNING: optional references may be absent from the source; a changed or re-encoded value of such a reference is then returned as plain text."}
	}
	var warnings []string
	if grant.TemplateSHA256 == "" {
		warnings = append(warnings, "WARNING: no template is pinned. The recipient chooses where in the target every approved secret is placed, including places the application publishes or executes.")
	} else {
		warnings = append(warnings, "Only the template with SHA-256 "+grant.TemplateSHA256+" is accepted; confirm where it places each secret.")
	}
	return append(warnings, "The command controls the permissions of the written file. Start it with `umask 077`, and write a temporary file in the target directory, check it, then `mv` it into place; an existing file keeps no mode across `mv`.")
}

func revokeTextAdapter(_ context.Context, args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 1, errors.New("text-adapter revocation requires root")
	}
	if appstore.RejectBrokerEnv() != nil {
		return 1, errors.New("revocation is unavailable in broker sessions")
	}
	if len(args) != 1 {
		return 1, errors.New("usage: ssjack text-adapter revoke GRANT_ID")
	}
	if err := declarativeauthority.RevokeTextAdapter(args[0]); err != nil {
		return 1, err
	}
	return 0, nil
}

func loadCLITextGrant(id string, streaming bool) (declarativeauthority.TextAdapterGrant, error) {
	if streaming {
		return declarativeauthority.LoadTextStream(id, os.Geteuid(), time.Now())
	}
	return declarativeauthority.LoadTextAdapter(id, os.Geteuid(), time.Now())
}

func runTextStreamHarness(ctx context.Context, installation *appstorecrypto.Installation, mode, grantID, profile, credential string, runner remote.StreamRunner, guard remote.GuardProvider, command []string) (int, error) {
	if len(command) == 0 {
		return 1, errors.New("streaming text adapter requires an explicit harness")
	}
	construct := appstorecrypto.NewTextStreamAdapter
	if mode == "reverse-copy-stream-v2" {
		construct = appstorecrypto.NewReverseTextStreamAdapter
	} else if mode != "hydrate-stream-v2" {
		return 1, errors.New("invalid streaming text-adapter direction")
	}
	adapter, err := construct(ctx, installation, grantID, profile, credential, runner)
	if err != nil {
		return 1, errors.New("streaming text-adapter grant validation failed")
	}
	defer adapter.Close()
	adapter.SetOutputGuard(guard)
	var server *apptransport.Server
	if mode == "reverse-copy-stream-v2" {
		server, err = apptransport.ListenWithReverseTextStreamAdapter(ctx, profile, runner, adapter)
	} else {
		server, err = apptransport.ListenWithTextStreamAdapter(ctx, profile, runner, adapter)
	}
	if err != nil {
		return 1, err
	}
	defer server.Close()
	child := exec.CommandContext(ctx, command[0], command[1:]...)
	child.Env = apptransport.Environment(os.Environ(), server.Bootstrap())
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := child.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func revokeTextStreamAdapter(_ context.Context, args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 1, errors.New("streaming text-adapter revocation requires root")
	}
	if appstore.RejectBrokerEnv() != nil {
		return 1, errors.New("revocation is unavailable in broker sessions")
	}
	if len(args) != 1 {
		return 1, errors.New("usage: ssjack text-adapter revoke-stream GRANT_ID")
	}
	if err := declarativeauthority.RevokeTextStream(args[0]); err != nil {
		return 1, err
	}
	return 0, nil
}
