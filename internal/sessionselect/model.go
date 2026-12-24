// Package sessionselect is the list in which the owner chooses what a session
// may use. It shows names only and grants nothing.
package sessionselect

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
)

var ErrSelection = errors.New("the session list is unavailable")

// maxEntries bounds the list; a database holds fewer.
const maxEntries = 512

// Entry is one row. Section is the heading it stands under; the sections keep
// the order of their first entries.
type Entry struct {
	Section, Name, Detail string
	Blocked               string // why the row cannot be chosen
	Checked               bool
	New                   bool // was not offered the last time
}

// Limit bounds the chosen rows of some sections together.
type Limit struct {
	Max      int
	Sections []string
}

type row struct {
	Entry
	index int // in the caller's list
}

type Model struct {
	rows      []row
	limit     Limit
	needed    []string // sections of which one row should be chosen
	cursor    int      // in visible()
	filter    string
	filtering bool
	message   string
	warned    bool
	done      bool
	confirmed bool
	width     int
	height    int
}

// New copies the entries. Without any row chosen in the needed sections the
// list asks once more.
func New(entries []Entry, limit Limit, needed ...string) (*Model, error) {
	if len(entries) == 0 || len(entries) > maxEntries {
		return nil, ErrSelection
	}
	m := &Model{limit: limit, needed: needed}
	order := map[string]int{}
	for i, entry := range entries {
		if entry.Section == "" || entry.Name == "" {
			return nil, ErrSelection
		}
		if _, seen := order[entry.Section]; !seen {
			order[entry.Section] = len(order)
		}
		entry.Checked = entry.Checked && entry.Blocked == ""
		m.rows = append(m.rows, row{entry, i})
	}
	// The last choice comes first, so it is seen without scrolling.
	slices.SortStableFunc(m.rows, func(a, b row) int {
		if d := order[a.Section] - order[b.Section]; d != 0 {
			return d
		}
		if a.Checked != b.Checked {
			if a.Checked {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if m.count(limit.Sections...) > limit.Max {
		return nil, ErrSelection
	}
	return m, nil
}

func (m *Model) count(sections ...string) int {
	count := 0
	for _, r := range m.rows {
		if r.Checked && slices.Contains(sections, r.Section) {
			count++
		}
	}
	return count
}

func (m *Model) Init() tea.Cmd { return nil }

// visible returns the positions of the rows that match the filter.
func (m *Model) visible() []int {
	var result []int
	filter := strings.ToLower(m.filter)
	for i, r := range m.rows {
		if filter == "" || strings.Contains(strings.ToLower(r.Section+" "+r.Name+" "+r.Detail), filter) {
			result = append(result, i)
		}
	}
	return result
}

func (m *Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if m.done || len(m.rows) == 0 {
		return m, nil
	}
	if size, ok := message.(tea.WindowSizeMsg); ok {
		m.width, m.height = size.Width, size.Height
		return m, nil
	}
	key, ok := message.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	name := key.String()
	if name != "enter" {
		m.warned, m.message = false, ""
	}
	if name == "ctrl+c" {
		m.done = true
		return m, tea.Quit
	}
	if m.filtering && m.typed(key) {
		return m, nil
	}
	visible := m.visible()
	switch name {
	case "esc":
		if m.filter == "" {
			m.done = true
			return m, tea.Quit
		}
		m.filter, m.cursor = "", 0
	case "q":
		m.done = true
		return m, tea.Quit
	case "/":
		m.filtering = true
	case "down", "j", "tab":
		m.move(1, len(visible))
	case "up", "k", "shift+tab":
		m.move(-1, len(visible))
	case "pgdown":
		m.cursor = max(0, min(m.cursor+m.window(), len(visible)-1))
	case "pgup":
		m.cursor = max(0, m.cursor-m.window())
	case "home":
		m.cursor = 0
	case "end":
		m.cursor = max(0, len(visible)-1)
	case "space", " ":
		if len(visible) != 0 {
			m.toggle(visible[m.cursor])
		}
	case "a":
		if len(visible) != 0 {
			m.toggleSection(visible)
		}
	case "enter":
		return m, m.confirm()
	}
	return m, nil
}

// typed edits the filter; it reports false for keys that move or finish.
func (m *Model) typed(key tea.KeyPressMsg) bool {
	switch key.String() {
	case "enter":
		m.filtering = false
	case "esc":
		m.filtering, m.filter = false, ""
	case "backspace":
		if m.filter == "" {
			m.filtering = false
		}
		_, size := utf8.DecodeLastRuneInString(m.filter)
		m.filter = m.filter[:len(m.filter)-size]
	case "up", "down", "tab", "shift+tab":
		m.filtering = false
		return false
	default:
		if printable(key.Text) == key.Text && len(m.filter)+len(key.Text) <= 64 {
			m.filter += key.Text
		}
	}
	m.cursor = 0
	return true
}

func (m *Model) move(step, count int) {
	if count != 0 {
		m.cursor = (m.cursor + step + count) % count
	}
}

func (m *Model) toggle(position int) bool {
	r := &m.rows[position]
	if r.Blocked != "" {
		m.message = printable(r.Name) + ": " + printable(r.Blocked)
		return false
	}
	if !r.Checked && slices.Contains(m.limit.Sections, r.Section) && m.count(m.limit.Sections...) == m.limit.Max {
		m.message = fmt.Sprintf("%s: at most %d entries together.", strings.Join(m.limit.Sections, " and "), m.limit.Max)
		return false
	}
	r.Checked = !r.Checked
	return true
}

// toggleSection chooses all visible rows of the section under the cursor, or
// none if all are chosen already.
func (m *Model) toggleSection(visible []int) {
	section, all := m.rows[visible[m.cursor]].Section, true
	var rows []int
	for _, position := range visible {
		if r := m.rows[position]; r.Section == section && r.Blocked == "" {
			rows = append(rows, position)
			all = all && r.Checked
		}
	}
	for _, position := range rows {
		if m.rows[position].Checked == all && !m.toggle(position) {
			return
		}
	}
}

func (m *Model) confirm() tea.Cmd {
	if len(m.needed) != 0 && m.count(m.needed...) == 0 && !m.warned {
		m.warned, m.message = true, "No connection is chosen. Press Enter again to go on without one."
		return nil
	}
	m.done, m.confirmed = true, true
	return tea.Quit
}

// Result tells for every entry of the caller's list whether it was chosen. It
// is valid only after an explicit confirmation.
func (m *Model) Result() ([]bool, bool) {
	if !m.done || !m.confirmed {
		return nil, false
	}
	chosen := make([]bool, len(m.rows))
	for _, r := range m.rows {
		chosen[r.index] = r.Checked
	}
	return chosen, true
}

// Title is the first line of the list.
const Title = "Choose what this session may use"

const help = "Space: choose   a: whole section   /: find   Enter: start   Esc: cancel"

// window is the number of lines for headings and rows.
func (m *Model) window() int {
	if m.height <= 0 {
		return 20
	}
	return max(3, m.height-6)
}

func (m *Model) View() tea.View {
	var lines []string
	focus, section := 0, ""
	for i, position := range m.visible() {
		r := m.rows[position]
		if r.Section != section {
			section = r.Section
			total := 0
			for _, other := range m.rows {
				if other.Section == section {
					total++
				}
			}
			lines = append(lines, fmt.Sprintf(" %s  (%d of %d)", printable(section), m.count(section), total))
		}
		pointer, mark := " ", " "
		if i == m.cursor {
			pointer, focus = ">", len(lines)
		}
		if r.Checked {
			mark = "x"
		}
		line := fmt.Sprintf("%s [%s] %s", pointer, mark, printable(r.Name))
		if r.New {
			line += "  (new)"
		}
		if r.Blocked != "" {
			line += "  (" + printable(r.Blocked) + ")"
		}
		if r.Detail != "" {
			line += "  " + printable(r.Detail)
		}
		lines = append(lines, line)
	}
	window := m.window()
	start := min(max(0, focus-window/2), max(0, len(lines)-window))
	end := min(start+window, len(lines))

	out := []string{Title, help, ""}
	out = append(out, lines[start:end]...)
	if len(lines) == 0 {
		out = append(out, " (nothing found)")
	}
	status := ""
	if start > 0 || end < len(lines) {
		status = fmt.Sprintf("Lines %d-%d of %d", start+1, end, len(lines))
	}
	if m.filtering || m.filter != "" {
		status = strings.TrimSpace(status + "   Find: " + m.filter)
		if m.filtering {
			status += "_"
		}
	}
	out = append(out, status, m.message)
	for i, line := range out {
		out[i] = shorten(line, m.width)
	}
	return tea.NewView(strings.Join(out, "\n") + "\n")
}

// shorten keeps a row on one line, so the window height stays right.
func shorten(line string, width int) string {
	if width <= 1 || utf8.RuneCountInString(line) < width {
		return line
	}
	return string([]rune(line)[:max(0, width-4)]) + "..."
}

// printable keeps stored text from controlling the terminal.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return '?'
		}
		return r
	}, text)
}
