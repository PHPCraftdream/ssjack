package ownercommand

import (
	"errors"
	"strings"
	"testing"
)

func TestParseAcceptsMetadataAndExplicitScopes(t *testing.T) {
	for _, args := range [][]string{
		{"add-server", "--name=production", "--address", "example.invalid:22", "--account", "main", "--auth", "password"},
		{"add-account", "--server", "production", "--account", "second", "--key-file", "synthetic-key.pem"},
		{"edit-secret", "--scope", "server", "--server", "production", "--secret", "token"},
		{"export", "--scope", "global", "--destination", "synthetic.zip"},
		{"export", "--scope", "mcp", "--mcp-accounts", "00000000000000000000000000000001", "--destination", "synthetic.zip"},
		{"export"}, {"import", "--file", "synthetic.zip"}, {"pending", "--action", "resume-import"},
		{"add-mcp-server", "--name", "docs", "--url", "https://docs.invalid/mcp"},
		{"add-mcp-account", "--server", "docs", "--account", "work", "--auth", "bearer", "--credential-action", "replace"},
		{"edit-mcp-account", "--server", "docs", "--account", "work", "--auth", "basic", "--login", "operator", "--enabled", "false", "--credential-action", "keep"},
		{"add-jack-binding", "--server", "mcp-docs", "--account", "work", "--ssh-server", "production", "--ssh-account", "deploy"},
		{"replace-jack-binding", "--server", "mcp-docs", "--account", "work", "--ssh-server", "production", "--ssh-account", "deploy"},
		{"edit-mcp-header", "--server", "docs", "--account", "work", "--header", "X-Api-Key", "--header-action", "clear"},
	} {
		request, err := Parse(args, "", "")
		if err != nil || request.Action != args[0] {
			t.Fatalf("metadata command rejected: %s", args[0])
		}
		if strings.Contains(strings.Join(args, " "), "--key-file") && request.Fields["Authentication"] != "key" {
			t.Fatal("key-file did not bind key authentication")
		}
	}
	if _, err := Parse([]string{"edit-account"}, "production", "main"); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsAmbiguitySecretInputsAndConfirmationBypass(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"add-server", "--password", "synthetic"},
		{"add-secret", "--scope", "global", "--value", "synthetic"},
		{"import", "--archive-password", "synthetic"}, {"link", "--master", "synthetic"},
		{"remove-secret", "--scope", "global", "--secret", "token", "--confirmation", "REMOVE"},
		{"export", "--yes"}, {"export", "--format", "plaintext", "--confirmation", "EXPORT PLAINTEXT"},
		{"edit-server"}, {"edit-account", "--server", "production"},
		{"edit-secret", "--secret", "token"}, {"add-secret", "--scope", "server"},
		{"add-secret", "--scope", "global", "--server", "production"},
		{"export", "--scope", "all", "--server", "production"},
		{"export", "--scope", "mcp"},
		{"export", "--mcp-accounts", "unknown"},
		{"export", "--mcp-accounts", "00000000000000000000000000000001,00000000000000000000000000000001"},
		{"export", "--mcp-accounts", strings.Repeat("00000000000000000000000000000001,", 64) + "00000000000000000000000000000001"},
		{"edit-proxy", "--server", "production", "--type", "https"},
		{"pending", "--action", "automatic-replay"},
		{"add-server", "--auth", "password", "--key-file", "synthetic.pem"},
		{"add-server", "--name", "first", "--name", "second"},
		{"add-server", "--name", "first\x1b[31m"},
		{"import", "--file"}, {"import", "--file", strings.Repeat("x", 16385)},
		{"edit-mcp-server"}, {"edit-mcp-account", "--server", "docs"},
		{"add-mcp-account", "--server", "docs", "--auth", "oauth"},
		{"edit-mcp-server", "--server", "docs", "--enabled", "yes"},
		{"edit-mcp-account", "--server", "docs", "--account", "work", "--credential", "synthetic"},
		{"edit-mcp-header", "--server", "docs", "--account", "work", "--header-value", "synthetic"},
		{"edit-mcp-header", "--server", "docs", "--account", "work", "--header-action", "keep"},
		{"remove-mcp-server", "--server", "docs", "--confirmation", "REMOVE"},
	} {
		_, err := Parse(args, "", "")
		if !errors.Is(err, ErrArguments) {
			t.Fatalf("unsafe or ambiguous input was accepted: action=%q", args)
		}
		if err.Error() != ErrArguments.Error() {
			t.Fatal("parser echoed an argument value")
		}
	}
	if _, err := Parse([]string{"edit-account", "--server", "production"}, "production", "main"); !errors.Is(err, ErrArguments) {
		t.Fatal("duplicate global and local selection accepted")
	}
}

func TestParseJackBindingActionsAcceptOnlyTheirMetadataSelectors(t *testing.T) {
	for _, test := range []struct {
		action  string
		options []string
	}{
		{"add-jack-binding", []string{"--ssh-server", "production", "--ssh-account", "deploy"}},
		{"replace-jack-binding", []string{"--ssh-server", "production", "--ssh-account", "deploy"}},
		{"remove-jack-binding", nil},
	} {
		args := append([]string{test.action, "--server", "mcp-docs", "--account", "work"}, test.options...)
		request, err := Parse(args, "", "")
		if err != nil {
			t.Fatalf("%s metadata command rejected: %v", test.action, err)
		}
		if request.Action != test.action || request.Server != "mcp-docs" || request.Account != "work" || request.Secret != "" || request.Scope != "" {
			t.Fatalf("%s did not preserve only the MCP selectors: %#v", test.action, request)
		}
		wantFields := 0
		if test.action != "remove-jack-binding" {
			wantFields = 2
		}
		if len(request.Fields) != wantFields || (wantFields == 2 && (request.Fields["SSH server"] != "production" || request.Fields["SSH account"] != "deploy")) {
			t.Fatalf("%s accepted unexpected metadata: %#v", test.action, request)
		}
	}
}

func TestParseJackBindingRejectsTerminalOnlyInputsAndPrefills(t *testing.T) {
	for _, test := range []struct {
		action string
		option string
	}{
		{"add-jack-binding", "--invite"}, {"replace-jack-binding", "--invite"}, {"remove-jack-binding", "--invite"},
		{"add-jack-binding", "--server-key"}, {"replace-jack-binding", "--server-key"}, {"remove-jack-binding", "--server-key"},
		{"add-jack-binding", "--audience"}, {"replace-jack-binding", "--audience"}, {"remove-jack-binding", "--audience"},
		{"add-jack-binding", "--port"}, {"replace-jack-binding", "--port"}, {"remove-jack-binding", "--port"},
		{"add-jack-binding", "--gateway-port"}, {"replace-jack-binding", "--gateway-port"}, {"remove-jack-binding", "--gateway-port"},
		{"add-jack-binding", "--loopback-gateway-port"}, {"replace-jack-binding", "--loopback-gateway-port"}, {"remove-jack-binding", "--loopback-gateway-port"},
		{"add-jack-binding", "--server-public-key"}, {"replace-jack-binding", "--server-public-key"}, {"remove-jack-binding", "--server-public-key"},
		{"add-jack-binding", "--expected-admin"}, {"replace-jack-binding", "--expected-admin"}, {"remove-jack-binding", "--expected-admin"},
		{"add-jack-binding", "--expected-admin-confirmation"}, {"replace-jack-binding", "--expected-admin-confirmation"}, {"remove-jack-binding", "--expected-admin-confirmation"},
		{"add-jack-binding", "--confirmation"}, {"replace-jack-binding", "--confirmation"}, {"remove-jack-binding", "--confirmation"},
		{"add-jack-binding", "--replace-confirmation"}, {"replace-jack-binding", "--replace-confirmation"}, {"remove-jack-binding", "--replace-confirmation"},
		{"add-jack-binding", "--remove-confirmation"}, {"replace-jack-binding", "--remove-confirmation"}, {"remove-jack-binding", "--remove-confirmation"},
		{"add-jack-binding", "--enrollment-confirmation"}, {"replace-jack-binding", "--enrollment-confirmation"}, {"remove-jack-binding", "--enrollment-confirmation"},
		{"add-jack-binding", "--exact-enrollment-confirmation"}, {"replace-jack-binding", "--exact-enrollment-confirmation"}, {"remove-jack-binding", "--exact-enrollment-confirmation"},
		{"replace-jack-binding", "--binding-token"}, {"remove-jack-binding", "--binding-token"},
		{"remove-jack-binding", "--ssh-server"}, {"remove-jack-binding", "--ssh-account"},
	} {
		args := []string{test.action, "--server", "mcp-docs", "--account", "work", test.option, "synthetic-terminal-only-value"}
		if _, err := Parse(args, "", ""); !errors.Is(err, ErrArguments) {
			t.Errorf("%s accepted prohibited option %s", test.action, test.option)
		}
	}
}

func TestJackBindingSpecsExposeOnlyApprovedMetadata(t *testing.T) {
	for _, test := range []struct {
		action  string
		options map[string]string
	}{
		{"add-jack-binding", map[string]string{"ssh-server": "SSH server", "ssh-account": "SSH account", "encryption": "Encryption"}},
		{"replace-jack-binding", map[string]string{"ssh-server": "SSH server", "ssh-account": "SSH account", "encryption": "Encryption"}},
		{"remove-jack-binding", nil},
	} {
		spec, ok := Lookup(test.action)
		if !ok || spec.Scope != "mcp-account" || len(spec.Options) != len(test.options) {
			t.Fatalf("%s has incorrect command scope or option set: %#v", test.action, spec)
		}
		for option, label := range test.options {
			if spec.Options[option] != label {
				t.Errorf("%s has unexpected metadata option %s", test.action, option)
			}
		}
	}
}

func TestPublicOptionsCannotSupplySecretsOrApproval(t *testing.T) {
	seen := make(map[string]bool)
	for _, spec := range Specs() {
		if seen[spec.Action] {
			t.Fatal("duplicate owner action")
		}
		seen[spec.Action] = true
		for option, label := range spec.Options {
			if label == "Confirmation" || label == "MCP credential" || label == "Header credential" || label == "Value" || label == "Archive password" || label == "Proxy password" || label == "Store unlock secret" || (label == "Credential" && option != "key-file") {
				t.Fatalf("secret or approval has an argv option: %s", option)
			}
		}
	}
}
