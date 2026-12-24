package sessionselect

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func press(m *Model, keys ...rune) (quit bool) {
	for _, code := range keys {
		message := tea.KeyPressMsg{Code: code}
		if code >= ' ' && code < 127 {
			message.Text = string(code)
		}
		_, command := m.Update(message)
		quit = command != nil
	}
	return quit
}

func sample() []Entry {
	return []Entry{
		{Section: "SSH", Name: "nas/backup"}, {Section: "SSH", Name: "box/deploy", Checked: true},
		{Section: "MCP-JACK", Name: "pc/agent", New: true, Detail: "https://pc.example/mcp"},
		{Section: "SECRETS", Name: "OLD", Blocked: "no value", Checked: true}, {Section: "SECRETS", Name: "DB_PASSWORD"},
	}
}

func model(t *testing.T, entries []Entry) *Model {
	t.Helper()
	m, err := New(entries, Limit{16, []string{"MCP-JACK", "MCP"}}, "SSH", "MCP-JACK", "MCP")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func result(t *testing.T, m *Model, entries []Entry) []string {
	t.Helper()
	chosen, ok := m.Result()
	if !ok {
		t.Fatal("not confirmed")
	}
	var names []string
	for i, entry := range entries {
		if chosen[i] {
			names = append(names, entry.Name)
		}
	}
	return names
}

func TestEnterStartsWithTheLastChoice(t *testing.T) {
	entries := sample()
	m := model(t, entries)
	view := m.View().Content
	order := []string{Title, " SSH  (1 of 2)", "> [x] box/deploy", "  [ ] nas/backup", " MCP-JACK  (0 of 1)", "[ ] pc/agent  (new)  https://pc.example/mcp", " SECRETS  (0 of 2)", "[ ] DB_PASSWORD", "[ ] OLD  (no value)"}
	last := -1
	for _, want := range order {
		if at := strings.Index(view, want); at <= last {
			t.Fatalf("%q is missing or in the wrong place:\n%s", want, view)
		} else {
			last = at
		}
	}
	if _, ok := m.Result(); ok {
		t.Fatal("a remembered choice became a confirmation")
	}
	if !press(m, tea.KeyEnter) || !slices.Equal(result(t, m, entries), []string{"box/deploy"}) {
		t.Fatal("Enter did not start")
	}
	press(m, tea.KeySpace)
	if !slices.Equal(result(t, m, entries), []string{"box/deploy"}) {
		t.Fatal("a late key changed the result")
	}
}

func TestRowsAreChosenAndFound(t *testing.T) {
	entries := sample()
	m := model(t, entries)
	press(m, tea.KeyDown, tea.KeySpace, tea.KeyDown, tea.KeySpace)
	press(m, '/', 'd', 'b', '_')
	if view := m.View().Content; strings.Contains(view, "box/deploy") || !strings.Contains(view, "Find: db_") {
		t.Fatalf("filter:\n%s", view)
	}
	press(m, tea.KeyEnter, tea.KeySpace, tea.KeyEsc)
	if view := m.View().Content; !strings.Contains(view, "box/deploy") {
		t.Fatal("Esc did not clear the filter")
	}
	press(m, tea.KeyEnd, tea.KeySpace)
	if !strings.Contains(m.View().Content, "OLD: no value") {
		t.Error("a blocked row gives no reason")
	}
	press(m, tea.KeyEnter)
	if got := result(t, m, entries); !slices.Equal(got, []string{"nas/backup", "box/deploy", "pc/agent", "DB_PASSWORD"}) {
		t.Errorf("chosen: %v", got)
	}
}

func TestWholeSection(t *testing.T) {
	entries := sample()
	m := model(t, entries)
	press(m, 'a')
	if m.count("SSH") != 2 || m.count("MCP-JACK") != 0 {
		t.Fatal("the section was not chosen")
	}
	press(m, 'a')
	if m.count("SSH") != 0 {
		t.Fatal("the section was not cleared")
	}
	press(m, '/', 'n', 'a', 's', tea.KeyEnter, 'a')
	if m.count("SSH") != 1 {
		t.Error("the filter did not limit the section")
	}
}

func TestCancelAndMissingConnection(t *testing.T) {
	for _, message := range []tea.KeyPressMsg{{Code: tea.KeyEsc}, {Code: 'c', Mod: tea.ModCtrl}, {Code: 'q', Text: "q"}} {
		m := model(t, sample())
		if _, command := m.Update(message); command == nil {
			t.Errorf("%v did not cancel", message)
		}
		if _, ok := m.Result(); ok {
			t.Errorf("%v returned a choice", message)
		}
	}
	m := model(t, sample())
	press(m, tea.KeySpace)
	if press(m, tea.KeyEnter) || !strings.Contains(m.View().Content, "Press Enter again") {
		t.Fatal("started without a connection and without a question")
	}
	press(m, tea.KeyDown)
	if press(m, tea.KeyEnter) || !press(m, tea.KeyEnter) {
		t.Fatal("the question was not asked again, or the second Enter did not start")
	}
}

func TestLongListsStayInsideTheWindow(t *testing.T) {
	entries := []Entry{{Section: "SSH", Name: "box/deploy", Checked: true}}
	for i := range 100 {
		entries = append(entries, Entry{Section: "MCP-JACK", Name: fmt.Sprintf("pc%03d", i), Detail: strings.Repeat("x", 200)})
	}
	m := model(t, entries)
	m.Update(tea.WindowSizeMsg{Width: 60, Height: 15})
	for step := range 205 {
		view := m.View().Content
		lines := strings.Split(strings.TrimSuffix(view, "\n"), "\n")
		if len(lines) > 14 || strings.Count(view, "\n>") != 1 {
			t.Fatalf("step %d: %d lines\n%s", step, len(lines), view)
		}
		for _, line := range lines {
			if len(line) >= 60 {
				t.Fatalf("a line of %d characters", len(line))
			}
		}
		press(m, tea.KeyDown)
	}
	press(m, tea.KeyEnd, 'a')
	if m.count("MCP-JACK") != 16 || !strings.Contains(m.View().Content, "at most 16") {
		t.Errorf("limit: %d", m.count("MCP-JACK"))
	}
	if chosen := m.count("MCP-JACK", "MCP"); chosen != 16 {
		t.Errorf("together: %d", chosen)
	}
	press(m, tea.KeyPgUp, tea.KeyPgUp, tea.KeyHome)
	if !strings.Contains(m.View().Content, "> [x] box/deploy") {
		t.Error("Home did not return")
	}
}

func TestStoredTextCannotControlTheTerminal(t *testing.T) {
	m := model(t, []Entry{{Section: "SSH", Name: "box\x1b[2J", Detail: "a\nb\u202e", Blocked: "\x07"}})
	press(m, tea.KeySpace)
	if view := m.View().Content; strings.ContainsAny(view, "\x1b\x07\u202e") || !strings.Contains(view, "box?[2J") {
		t.Errorf("view %q", view)
	}
}

func TestInvalidListsAreRefused(t *testing.T) {
	for name, entries := range map[string][]Entry{
		"empty": nil, "no name": {{Section: "SSH"}}, "no section": {{Name: "x"}},
		"too long": slices.Repeat([]Entry{{Section: "SSH", Name: "x"}}, maxEntries+1),
		"limit":    slices.Repeat([]Entry{{Section: "MCP-JACK", Name: "x", Checked: true}}, 17),
	} {
		if _, err := New(entries, Limit{16, []string{"MCP-JACK", "MCP"}}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, ok := (&Model{}).Result(); ok {
		t.Error("an empty model returned a choice")
	}
}
