package transfercore

import "testing"

func TestForbiddenComponents(t *testing.T) {
	for _, name := range []string{".git", ".GIT", ".\u017fsh", ".\u00dfh", ".g\u200cit", ".claude", ".mcp.json", ".MCP.JSON", ".envrc", ".github"} {
		if !ForbiddenLocalComponent(name) {
			t.Errorf("ForbiddenLocalComponent(%q) = false", name)
		}
	}
	for _, name := range []string{"git", ".gitignore", ".env", "mcp.json"} {
		if ForbiddenLocalComponent(name) {
			t.Errorf("ForbiddenLocalComponent(%q) = true", name)
		}
	}
	for _, name := range []string{".git", ".\u017fsh", ".claude", ".mcp.json"} {
		if !ForbiddenSourceComponent(name) {
			t.Errorf("ForbiddenSourceComponent(%q) = false", name)
		}
	}
	for _, name := range []string{".github", ".vscode", ".husky", ".hg", ".svn", ".envrc"} {
		if ForbiddenSourceComponent(name) {
			t.Errorf("ForbiddenSourceComponent(%q) = true", name)
		}
	}
}
