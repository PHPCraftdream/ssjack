package ownercommands

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func TestEveryMenuManagementActionHasACommandAndEveryCommandHasAForm(t *testing.T) {
	b := fixture(t)
	type route struct {
		server, account string
		path            []string
	}
	pages := []route{{}, {path: []string{"Servers"}}, {server: "production"}, {server: "production", account: "main"}, {path: []string{"Global secrets"}}, {path: []string{"Global secrets", "token"}}, {server: "production", path: []string{"Server secrets"}}, {path: []string{"Remote MCP servers"}}, {path: []string{"Remote MCP servers", "docs"}}, {path: []string{"Remote MCP servers", "docs", "work"}}, {path: []string{"Remote MCP servers", "bound-docs", "bound"}}}
	found := make(map[string]bool)
	actionLine := regexp.MustCompile(`(?m)^"[a-z]+(?:-[a-z]+)*"$`)
	for _, page := range pages {
		seen := make(map[string]bool)
		for i := 0; i < 40; i++ {
			m := menu(t, b, page.server, page.account, page.path...)
			for j := 0; j < i; j++ {
				key(m, tea.KeyDown)
			}
			label := selected(m)
			if seen[label] {
				break
			}
			seen[label] = true
			key(m, tea.KeyEnter)
			view := m.View().Content
			if strings.Contains(view, "Unsupported owner action") {
				t.Fatal("menu action has no handler")
			}
			if action := strings.Trim(actionLine.FindString(view), `"`); action != "" {
				if _, ok := ownercommand.Lookup(action); !ok {
					t.Fatalf("menu-only management action: %s", action)
				}
				found[action] = true
			}
		}
	}
	for _, action := range []string{"add-jack-binding", "replace-jack-binding", "remove-jack-binding"} {
		if !found[action] {
			t.Errorf("MCP-JACK menu action was not enumerated: %s", action)
		}
		spec, ok := ownercommand.Lookup(action)
		if !ok {
			t.Errorf("MCP-JACK menu action has no command spec: %s", action)
			continue
		}
		server, account := jackRoute(action)
		request, err := ownercommand.Parse([]string{action, "--server", server, "--account", account}, "", "")
		if err != nil {
			t.Errorf("%s selectors were rejected: %v", action, err)
			continue
		}
		m := ownertui.New(context.Background(), b)
		providerCalls := 0
		m.SetJackProvider(func(uint64) ownerjack.SSHProvider {
			providerCalls++
			return nil
		})
		beforeEffects := remoteEffects(b.state)
		beforeCalls, beforeChanges, beforeExports, beforeFlushes := len(b.calls), len(b.changes), len(b.exports), b.flushes
		if err := m.ConfigureCommand(request); err != nil || strings.Trim(actionLine.FindString(m.View().Content), `"`) != action {
			t.Errorf("%s command did not open its matching form (scope %s): %v", action, spec.Scope, err)
		}
		if providerCalls != 0 {
			t.Errorf("%s command form opening acquired the network provider %d times before typed confirmation", action, providerCalls)
		}
		if !reflect.DeepEqual(beforeEffects, remoteEffects(b.state)) || len(b.calls) != beforeCalls || len(b.changes) != beforeChanges || len(b.exports) != beforeExports || b.flushes != beforeFlushes {
			t.Errorf("%s command form opening caused backend effects", action)
		}
		menuServer, menuAccount, menuAction := "docs", "work", "[Enroll MCP-JACK binding]"
		if action != "add-jack-binding" {
			menuServer, menuAccount = "bound-docs", "bound"
			if action == "replace-jack-binding" {
				menuAction = "[Replace MCP-JACK binding]"
			} else {
				menuAction = "[Remove MCP-JACK binding]"
			}
		}
		interactive := menu(t, b, "", "", "Remote MCP servers", menuServer, menuAccount)
		interactive.SetJackProvider(func(uint64) ownerjack.SSHProvider {
			providerCalls++
			return nil
		})
		choose(t, interactive, menuAction)
		if providerCalls != 0 {
			t.Errorf("%s form opening acquired the network provider %d times before typed confirmation", action, providerCalls)
		}
		if commandView, menuView := m.View().Content, interactive.View().Content; commandView != menuView {
			t.Errorf("%s command and menu forms differ:\ncommand:\n%s\nmenu:\n%s", action, commandView, menuView)
		}
		if action != "add-jack-binding" {
			if len(b.metadata.RemoteMCP.JackBindings) != 1 {
				t.Fatalf("%s fixture has %d MCP-JACK binding metadata entries, want 1", action, len(b.metadata.RemoteMCP.JackBindings))
			}
			capturedToken := b.metadata.RemoteMCP.JackBindings[0].Token
			if !strings.Contains(m.View().Content, capturedToken) || !strings.Contains(interactive.View().Content, capturedToken) {
				t.Errorf("%s command/menu form omitted fixture's captured binding token %q", action, capturedToken)
			}
		}
	}
	for _, spec := range ownercommand.Specs() {
		if !found[spec.Action] {
			t.Errorf("CLI-only management action: %s", spec.Action)
		}
		args := []string{spec.Action}
		switch spec.Scope {
		case "server":
			args = append(args, "--server", "production")
		case "account":
			args = append(args, "--server", "production", "--account", "main")
		case "mcp-server":
			args = append(args, "--server", "docs")
		case "mcp-account":
			server, account := jackRoute(spec.Action)
			args = append(args, "--server", server, "--account", account)
		case "secrets":
			args = append(args, "--scope", "global")
		case "secret":
			args = append(args, "--scope", "global", "--secret", "token")
		}
		request, err := ownercommand.Parse(args, "", "")
		if err != nil {
			t.Fatal(err)
		}
		m := ownertui.New(context.Background(), b)
		if err := m.ConfigureCommand(request); err != nil {
			t.Fatalf("%s: %v", spec.Action, err)
		}
		if strings.Trim(actionLine.FindString(m.View().Content), `"`) != spec.Action {
			t.Fatalf("command bypassed the shared form: %s", spec.Action)
		}
	}
}

func TestJackBindingCommandFieldsCannotBePrefilled(t *testing.T) {
	const marker = "synthetic-prefill-must-not-appear"
	fields := []string{"Invite", "Server public key", "Audience", "Loopback gateway port", "Expected admin", "Confirmation"}
	for _, action := range []string{"add-jack-binding", "replace-jack-binding", "remove-jack-binding"} {
		server, account := jackRoute(action)
		for _, field := range fields {
			t.Run(action+"/"+field, func(t *testing.T) {
				b := fixture(t)
				request, err := ownercommand.Parse([]string{action, "--server", server, "--account", account}, "", "")
				if err != nil {
					t.Fatal(err)
				}
				request.Fields[field] = marker

				m := ownertui.New(context.Background(), b)
				providerCalls := 0
				m.SetJackProvider(func(uint64) ownerjack.SSHProvider {
					providerCalls++
					return nil
				})
				beforeEffects := remoteEffects(b.state)
				beforeCalls, beforeChanges, beforeExports, beforeFlushes := len(b.calls), len(b.changes), len(b.exports), b.flushes
				if err := m.ConfigureCommand(request); err == nil {
					t.Fatal("command accepted a prohibited field prefill")
				}
				if strings.Contains(m.View().Content, marker) {
					t.Fatal("command displayed a synthetic field prefill")
				}
				if providerCalls != 0 {
					t.Fatalf("refused command acquired the network provider %d times", providerCalls)
				}
				if !reflect.DeepEqual(beforeEffects, remoteEffects(b.state)) || len(b.calls) != beforeCalls || len(b.changes) != beforeChanges || len(b.exports) != beforeExports || b.flushes != beforeFlushes {
					t.Fatal("refused command caused backend effects")
				}
			})
		}
	}
}

func TestAddCommandRefusesExistingJackBinding(t *testing.T) {
	const want = "MCP-JACK binding changed or its captured token is stale; refresh metadata and confirm again. Nothing was sent or changed by this attempt."
	b := fixture(t)
	beforeEffects := remoteEffects(b.state)
	beforeBindings := b.state.RemoteMCP.Metadata().JackBindings
	beforeCalls, beforeChanges, beforeExports, beforeFlushes := len(b.calls), len(b.changes), len(b.exports), b.flushes
	request, err := ownercommand.Parse([]string{"add-jack-binding", "--server", "bound-docs", "--account", "bound"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	m := ownertui.New(context.Background(), b)
	providerCalls := 0
	m.SetJackProvider(func(uint64) ownerjack.SSHProvider {
		providerCalls++
		return nil
	})
	if err := m.ConfigureCommand(request); err != nil || !strings.Contains(m.View().Content, `"add-jack-binding"`) {
		t.Fatalf("add command did not open its form for the bound fixture account: %v", err)
	}
	apply(t, m, nil)
	if !strings.Contains(m.View().Content, want) {
		t.Fatalf("add refusal view did not contain exact fixed message %q", want)
	}
	if providerCalls != 0 {
		t.Fatalf("refused add acquired the network provider %d times", providerCalls)
	}
	if !reflect.DeepEqual(beforeEffects, remoteEffects(b.state)) || !reflect.DeepEqual(beforeBindings, b.state.RemoteMCP.Metadata().JackBindings) || len(b.calls) != beforeCalls || len(b.changes) != beforeChanges || len(b.exports) != beforeExports || b.flushes != beforeFlushes {
		t.Fatal("refused add command caused backend effects")
	}
}

func TestReplaceAndRemoveCommandsRefuseAbsentJackBinding(t *testing.T) {
	const want = "MCP-JACK binding changed or its captured token is stale; refresh metadata and confirm again. Nothing was sent or changed by this attempt."
	for _, action := range []string{"replace-jack-binding", "remove-jack-binding"} {
		t.Run(action, func(t *testing.T) {
			b := fixture(t)
			const accountID = "05050505050505050505050505050505"
			token, err := b.state.RemoteMCP.JackBindingToken(accountID)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.state.RemoteMCP.RemoveJackBinding(accountID, token); err != nil {
				t.Fatal(err)
			}
			b.metadata.RemoteMCP = b.state.RemoteMCP.Metadata()
			before := remoteEffects(b.state)
			beforeBindings := b.state.RemoteMCP.Metadata().JackBindings
			request, err := ownercommand.Parse([]string{action, "--server", "bound-docs", "--account", "bound"}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			m := ownertui.New(context.Background(), b)
			err = m.ConfigureCommand(request)
			if err == nil || err.Error() != want || !strings.Contains(m.View().Content, want) {
				t.Fatalf("refusal error=%v, view did not contain exact fixed message", err)
			}
			if !reflect.DeepEqual(before, remoteEffects(b.state)) || !reflect.DeepEqual(beforeBindings, b.state.RemoteMCP.Metadata().JackBindings) || len(b.calls) != 0 || len(b.changes) != 0 || len(b.exports) != 0 || b.flushes != 0 {
				t.Fatal("refused command caused backend effects")
			}
		})
	}
}

func accounts(v *vault.Vault) map[string]map[string]vault.Target {
	result := make(map[string]map[string]vault.Target)
	for _, server := range v.Servers {
		result[server.Name] = make(map[string]vault.Target)
		for account, profile := range server.Accounts {
			result[server.Name][account] = v.Targets[profile]
		}
	}
	return result
}

func remoteEffects(v *vault.Vault) map[string]any {
	if v.RemoteMCP == nil {
		return nil
	}
	result := map[string]any{"last": v.RemoteMCP.Last}
	for _, server := range v.RemoteMCP.Servers {
		result["server/"+server.Name] = server
	}
	for _, account := range v.RemoteMCP.Accounts {
		account.ServerID = v.RemoteMCP.Servers[account.ServerID].Name
		result["account/"+account.ServerID+"/"+account.Name] = account
	}
	return result
}

func TestParameterizedCommandsAndMenuProduceIdenticalOwnerEffects(t *testing.T) {
	cases := []struct {
		args, path      []string
		server, account string
		values          map[string]string
	}{
		{[]string{"rename-server", "--server", "production", "--name", "renamed"}, []string{"[Rename server]"}, "production", "", nil},
		{[]string{"edit-server", "--server", "production", "--address", "changed.invalid:2222"}, []string{"[Edit server connection]"}, "production", "", nil},
		{[]string{"edit-account", "--server", "production", "--account", "main", "--login", "changed", "--auth", "password", "--usage", "human"}, []string{"[Edit SSH account]"}, "production", "main", map[string]string{"Credential": "synthetic-input-secret"}},
		{[]string{"add-account", "--server", "production", "--account", "second", "--login", "second", "--auth", "password"}, []string{"[Add SSH account]"}, "production", "", map[string]string{"Credential": "synthetic-input-secret"}},
		{[]string{"edit-proxy", "--server", "production", "--type", "socks5", "--address", "proxy.invalid:1080", "--login", "proxy-user"}, []string{"[Edit SSH proxy]"}, "production", "", map[string]string{"Proxy password": "synthetic-input-secret"}},
		{[]string{"add-secret", "--scope", "global", "--name", "new-token"}, []string{"Global secrets", "[Add secret]"}, "", "", map[string]string{"Value": "synthetic-input-secret"}},
		{[]string{"edit-secret", "--scope", "global", "--secret", "token"}, []string{"Global secrets", "token", "[Change secret value]"}, "", "", map[string]string{"Value": "synthetic-input-secret"}},
		{[]string{"remove-secret", "--scope", "global", "--secret", "token"}, []string{"Global secrets", "token", "[Remove secret]"}, "", "", map[string]string{"Confirmation": "REMOVE"}},
		{[]string{"export", "--scope", "account", "--server", "production", "--account", "main", "--destination", "synthetic.zip", "--format", "plaintext"}, []string{"Export account and server secrets"}, "production", "main", map[string]string{"Confirmation": "EXPORT PLAINTEXT"}},
		{[]string{"link", "--directory", "synthetic-store"}, []string{"Link secret store"}, "", "", map[string]string{"Store unlock secret": "synthetic-input-secret"}},
		{[]string{"pending", "--action", "retry-db"}, []string{"Pending change"}, "", "", nil},
		{[]string{"add-mcp-server", "--name", "extra", "--url", "https://extra.invalid/mcp"}, []string{"Remote MCP servers", "[Add MCP server]"}, "", "", nil},
		{[]string{"edit-mcp-server", "--server", "docs", "--name", "renamed", "--url", "https://changed.invalid/mcp", "--enabled", "false"}, []string{"Remote MCP servers", "docs", "[Edit MCP server]"}, "", "", nil},
		{[]string{"remove-mcp-server", "--server", "docs"}, []string{"Remote MCP servers", "docs", "[Remove MCP server]"}, "", "", map[string]string{"Confirmation": "REMOVE"}},
		{[]string{"add-mcp-account", "--server", "docs", "--account", "second", "--auth", "basic", "--login", "operator", "--credential-action", "replace"}, []string{"Remote MCP servers", "docs", "[Add MCP account]"}, "", "", map[string]string{"MCP credential": "synthetic-input-secret"}},
		{[]string{"edit-mcp-account", "--server", "docs", "--account", "work", "--auth", "basic", "--login", "operator", "--credential-action", "replace", "--enabled", "false"}, []string{"Remote MCP servers", "docs", "work", "[Edit MCP account]"}, "", "", map[string]string{"MCP credential": "synthetic-input-secret"}},
		{[]string{"rename-mcp-account", "--server", "docs", "--account", "work", "--name", "renamed"}, []string{"Remote MCP servers", "docs", "work", "[Rename MCP account]"}, "", "", nil},
		{[]string{"remove-mcp-account", "--server", "docs", "--account", "work"}, []string{"Remote MCP servers", "docs", "work", "[Remove MCP account]"}, "", "", map[string]string{"Confirmation": "REMOVE"}},
		{[]string{"edit-mcp-header", "--server", "docs", "--account", "work", "--header", "X-Api-Key", "--header-action", "replace"}, []string{"Remote MCP servers", "docs", "work", "[Edit MCP credential header]"}, "", "", map[string]string{"Header credential": "synthetic-input-secret"}},
	}
	pin := fixture(t).state.Targets["production"].HostKeys[0]
	cases = append(cases, struct {
		args, path      []string
		server, account string
		values          map[string]string
	}{
		[]string{"add-server", "--name", "additional", "--address", "other.invalid:22", "--account", "main", "--login", "operator", "--auth", "password", "--usage", "both", "--host-keys", pin},
		[]string{"Servers", "[Add server]"}, "", "", map[string]string{"Credential": "synthetic-input-secret"},
	})
	for _, test := range cases {
		t.Run(test.args[0], func(t *testing.T) {
			left, right := fixture(t), fixture(t)
			request, err := ownercommand.Parse(test.args, "", "")
			if err != nil {
				t.Fatal(err)
			}
			values := make(map[string]string)
			for label, value := range request.Fields {
				values[label] = value
			}
			for label, value := range test.values {
				values[label] = value
			}
			command := ownertui.New(context.Background(), left)
			if err := command.ConfigureCommand(request); err != nil {
				t.Fatal(err)
			}
			interactive := menu(t, right, test.server, test.account, test.path...)
			apply(t, command, values)
			apply(t, interactive, values)
			if err := command.CommandResult(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(remoteEffects(left.state), remoteEffects(right.state)) || !reflect.DeepEqual(accounts(left.state), accounts(right.state)) || !reflect.DeepEqual(left.changes, right.changes) || !reflect.DeepEqual(left.exports, right.exports) || !reflect.DeepEqual(left.calls, right.calls) || left.linkedDirectory != right.linkedDirectory || !reflect.DeepEqual(left.linkedMaster, right.linkedMaster) {
				t.Fatal("command and menu used different owner effects or scopes")
			}
		})
	}
}

// jackRoute returns the MCP server and account an action is exercised on: add on
// an unbound account, replace and remove on the bound one (kept on its own server
// so that removing the shared docs server still succeeds).
func jackRoute(action string) (server, account string) {
	if action == "add-jack-binding" {
		return "docs", "work"
	}
	return "bound-docs", "bound"
}
