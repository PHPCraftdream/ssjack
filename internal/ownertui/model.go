package ownertui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/PHPCraftdream/ssjack/internal/ownercommand"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/owneredit"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerjackflow"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownertui/internal/approvals"
	"github.com/PHPCraftdream/ssjack/internal/stdindrain"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"golang.org/x/term"
)

type Backend interface {
	Metadata() (vault.DirectoryMetadata, error)
	Status() ownerdb.Status
	Edit(func(*vault.Vault) error) error
	SnapshotVault() (string, error)
	ApproveApplication(ownerpacket.ApprovalChange) error
	RevokeApplication(ownerpacket.ApprovalChange) error
	Submit(vault.OwnerChange) error
	Link(string, []byte) error
	Reconcile() error
	ResumeDraft() error
	CancelDraft() error
	RetryDatabase() error
	Export(ownerdb.ExportRequest) error
	Flush(context.Context) error
	Close(context.Context) error
	InspectImport(string, []byte) error
	ImportStatus() ownerdb.ImportStatus
	ConfirmImport() error
	ResumeImport() error
	AbortImport() error
}

type backend = Backend

type refreshMsg struct {
	epoch    uint64
	metadata vault.DirectoryMetadata
	status   ownerdb.Status
	imports  ownerdb.ImportStatus
	err      error
}

type operationMsg struct {
	err    error
	action string
	kid    string
	notice string
}
type closeMsg struct{ err error }
type tickMsg time.Time

const staleEnrolledJackMessage = "Binding changed after enrollment; ask the gateway administrator to remove the orphan key, then refresh the binding. Do not retry enrollment."

type Model struct {
	command  *ownercommand.State
	ctx      context.Context
	backend  backend
	metadata vault.DirectoryMetadata
	status   ownerdb.Status
	at       location
	stack    []location
	cursor   int
	form     *form
	message  string
	working  bool
	quitting bool
	height   int
	ready    bool
	epoch    uint64
	imp      ownerdb.ImportStatus // latest import status; metadata only
	// reselect blocks activation after a refresh changed the focused item.
	reselect            bool
	approvals           *approvals.Controller
	approvalsRevision   uint64
	approvalArmRevision uint64
	approvalCWD         string

	// connection is an owner-selected SSH request awaiting TakeConnection.
	connection     *Connection
	readSecret     func(int) ([]byte, error)
	jackProvider   func(uint64) ownerjack.SSHProvider
	jackEnroll     func(context.Context, ownerjack.SSHProvider, ownerjack.EnrollmentConfig) (ownerjack.Result, error)
	jackController *ownerjackflow.Controller
	orphanKID      string
	credentials    CredentialTools
	// notice is a fixed warning about the applied change, for after the program ends.
	notice string
}

// Notice returns the warning of the last applied change, or "".
func (m *Model) Notice() string { return m.notice }

func New(ctx context.Context, manager backend) *Model {
	return &Model{ctx: ctx, backend: manager, at: location{screen: databaseScreen}}
}

// Init marks the start of the form in the failure trace: every later time counts
// from it, so input that predates the first key of the test shows as an early burst.
func (m *Model) Init() tea.Cmd {
	m.note("ready")
	return m.refresh()
}

func (m *Model) SetSecretReader(read func(int) ([]byte, error)) { m.readSecret = read }

func (m *Model) SetJackProvider(provider func(uint64) ownerjack.SSHProvider) {
	m.jackProvider = provider
}

func (m *Model) SetJackEnroller(enroll func(context.Context, ownerjack.SSHProvider, ownerjack.EnrollmentConfig) (ownerjack.Result, error)) {
	m.jackEnroll = enroll
}

var (
	errSecretCancelled   = errors.New("secret entry cancelled")
	errSecretDrainFailed = errors.New("failed to drain terminal input")
)

type secretReadMsg struct {
	form  *form
	index int
	value []byte
	err   error
}
type secretExec struct {
	prompt string
	limit  int
	read   func(int) ([]byte, error)
	stdout io.Writer
	stderr io.Writer
	value  []byte
}

func (c *secretExec) SetStdin(io.Reader)    {}
func (c *secretExec) SetStdout(w io.Writer) { c.stdout = w }
func (c *secretExec) SetStderr(w io.Writer) { c.stderr = w }
func (c *secretExec) Run() error {
	read := c.read
	if read == nil {
		fd := int(os.Stdin.Fd())
		state, err := term.MakeRaw(fd)
		if err != nil {
			return errors.New("failed to read secret")
		}
		defer term.Restore(fd, state)
		read = readHiddenLineRaw
	}
	output := c.stdout
	if output == nil {
		output = c.stderr
	}
	if output == nil {
		output = os.Stderr
	}
	if _, err := fmt.Fprint(output, c.prompt); err != nil {
		return errors.New("failed to read secret")
	}
	value, err := read(c.limit)
	var cancel secretCancelError
	if c.read == nil && errors.As(err, &cancel) && cancel.midLine() {
		if awaitErr := finishInterruptedLine(output); awaitErr != nil {
			err = awaitErr
		}
	}
	if _, writeErr := fmt.Fprintln(output); err == nil {
		err = writeErr
	}
	if err != nil {
		clear(value)
		return err
	}
	if len(value) > c.limit {
		clear(value)
		return errors.New("secret exceeds field limit")
	}
	c.value = value
	return nil
}
func readHiddenLine(limit int) ([]byte, error) {
	if limit < 0 {
		return nil, errors.New("invalid secret limit")
	}
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, errors.New("failed to read secret")
	}
	defer term.Restore(fd, state)
	return readHiddenLineRaw(limit)
}
func readHiddenLineRaw(limit int) ([]byte, error) {
	if limit < 0 {
		return nil, errors.New("invalid secret limit")
	}
	value := make([]byte, 0, limit)
	var one [1]byte
	defer clear(one[:])
	for {
		if _, err := io.ReadFull(os.Stdin, one[:]); err != nil {
			clear(value)
			return nil, errors.New("failed to read secret")
		}
		switch one[0] {
		case '\r', '\n':
			if !utf8.Valid(value) {
				clear(value)
				return failSecretDrain("utf8")
			}
			return value, nil
		case 0x1b:
			clear(value)
			return failSecretDrain("esc")
		case 0x03:
			clear(value)
			return failSecretDrain("ctrl-c")
		case 0x08, 0x7f:
			if len(value) > 0 {
				_, size := utf8.DecodeLastRune(value)
				start := len(value) - size
				clear(value[start:])
				value = value[:start]
			}
		default:
			if one[0] < 0x20 || one[0] == 0x7f {
				clear(value)
				if one[0] == 0x09 {
					return failSecretDrain("tab")
				}
				return failSecretDrain("control")
			}
			if len(value) == limit {
				clear(value)
				return failSecretDrain("limit")
			}
			value = append(value, one[0])
		}
	}
}

// secretCancelError is errSecretCancelled plus the fixed reason the hidden read stopped; it never carries input.
type secretCancelError struct{ reason string }

func (e secretCancelError) Error() string        { return errSecretCancelled.Error() }
func (e secretCancelError) Is(target error) bool { return target == errSecretCancelled }

// midLine reports that the person may still be typing the value.
func (e secretCancelError) midLine() bool { return e.reason != "ctrl-c" && e.reason != "utf8" }

// finishInterruptedLine keeps the rest of an interrupted value away from the
// shell or the form that reads the terminal next.
func finishInterruptedLine(output io.Writer) error {
	if _, err := fmt.Fprint(output, "\r\nInput interrupted and discarded. Press Enter to continue: "); err != nil {
		return errSecretDrainFailed
	}
	if err := stdindrain.AwaitEnter(os.Stdin, stdindrain.DrainStdin); err != nil {
		return errSecretDrainFailed
	}
	return nil
}

func failSecretDrain(reason string) ([]byte, error) {
	if err := stdindrain.DrainStdin(); err != nil {
		return nil, errSecretDrainFailed
	}
	return nil, secretCancelError{reason}
}

func ReadHiddenLine(limit int) ([]byte, error) { return readHiddenLine(limit) }
func secretReadCommand(form *form, index, limit int, read func(int) ([]byte, error)) tea.Cmd {
	c := &secretExec{prompt: "Secret (hidden; Enter submits, Esc/Ctrl+C cancels): ", limit: limit, read: read}
	return tea.Exec(c, func(err error) tea.Msg {
		if err != nil {
			clear(c.value)
			return secretReadMsg{form: form, index: index, err: err}
		}
		value := c.value
		c.value = nil
		return secretReadMsg{form: form, index: index, value: value}
	})
}

var _ tea.ExecCommand = (*secretExec)(nil)

func nextTick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(at time.Time) tea.Msg { return tickMsg(at) })
}

func (m *Model) refresh() tea.Cmd {
	epoch := m.epoch
	return func() tea.Msg {
		metadata, status, imports, err := readOwnerSnapshot(m.backend)
		return refreshMsg{epoch: epoch, metadata: metadata, status: status, imports: imports, err: err}
	}
}

func (m *Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.height = msg.Height
		return m, nil
	case tickMsg:
		return m, m.refresh()
	case refreshMsg:
		if msg.epoch != m.epoch {
			return m, nextTick()
		}
		if msg.err == nil {
			m.applyMetadata(msg.metadata, msg.imports)
			if m.approvals != nil {
				m.approvals.SetRecords(m.metadata.Approvals)
				m.approvals.Refresh()
			}
			m.status, m.ready = msg.status, true
			m.approvalsRevision = m.status.Database.Revision
		} else {
			m.message = "Cannot refresh database metadata."
		}
		return m, nextTick()
	case operationMsg:
		m.epoch++
		m.working = false
		if isJackCommandAction(msg.action) {
			m.message = jackMessage(msg.err, msg.kid)
			if m.command != nil && (m.jackController == nil || m.jackController.Status() != ownerjackflow.StatePendingSave) {
				return m, m.commandDone(msg)
			}
			if msg.err != nil && safeCommandKID(msg.kid) != "" && !errors.Is(msg.err, ownerjackflow.ErrDefinite) && !errors.Is(msg.err, ownerjackflow.ErrSave) && !errors.Is(msg.err, ownerjackflow.ErrResolve) && !errors.Is(msg.err, ownerjackflow.ErrRemoveSave) {
				m.orphanKID = msg.kid
			}
			if errors.Is(msg.err, ownerjackflow.ErrResolve) || errors.Is(msg.err, ownerjackflow.ErrSave) || errors.Is(msg.err, ownerjackflow.ErrRemoveSave) {
				return m, nil
			}
			if msg.err == nil || errors.Is(msg.err, ownerjackflow.ErrBindingChanged) || errors.Is(msg.err, ownerjackflow.ErrDefinite) || errors.Is(msg.err, ownerjackflow.ErrUncertain) || errors.Is(msg.err, ownerjackflow.ErrAdminMismatch) || errors.Is(msg.err, ownerjackflow.ErrResultVerification) || errors.Is(msg.err, ownerjackflow.ErrStaleBinding) || errors.Is(msg.err, ownerjackflow.ErrResolve) {
				m.jackController = nil
			}
			if m.command != nil {
				return m, m.commandDone(msg)
			}
			return m, nil
		}
		if m.command != nil {
			return m, m.commandDone(msg)
		}
		if msg.action == "approvals" {
			m.approvals.Complete(msg.err)
			if _, ok := m.approvals.Pending(); !ok {
				m.approvalArmRevision = 0
			}
			return m, m.refresh()
		}
		if msg.action == "import" || msg.action == "import-confirm" {
			m.importDone(msg.action, msg.err)
			return m, nil
		}
		if msg.action == "export" {
			m.message = "Export written to the selected new file."
			if msg.err != nil {
				m.message = "Export failed; inspect the selected destination before retrying. No automatic retry."
			}
			return m, nil
		}
		if msg.err != nil {
			m.message = "Operation failed; changes may still need saving or reconciliation."
			var keyErr owneredit.KeyError
			var refused CredentialError
			if errors.As(msg.err, &keyErr) {
				m.message = "Change not applied: " + keyErr.Error() + "."
			} else if errors.As(msg.err, &refused) {
				m.message = "Not done: " + escaped(refused.Error()) + "."
			}
		} else if strings.HasPrefix(msg.action, "export-") {
			m.message = msg.notice
		} else {
			m.message = "Change applied. Check persistence status below."
			if msg.notice != "" {
				m.message += " " + msg.notice
			}
		}
		return m, nil
	case closeMsg:
		m.working, m.quitting = false, false
		if msg.err == nil {
			return m, tea.Quit
		}
		m.message = "Exit stopped: save or reconcile pending changes, then retry."
		return m, nil
	case secretReadMsg:
		if msg.form != nil {
			msg.form.reading = false
		}
		m.note(secretEvent(msg.err))
		if errors.Is(msg.err, errSecretDrainFailed) {
			clear(msg.value)
			if m.form != nil {
				m.back()
			}
			m.message = "Secret input could not be safely drained; exiting."
			if m.command != nil {
				m.command.Err = ownercommand.ErrOperation
			}
			return m, tea.Quit
		}
		if m.form == nil || msg.form != m.form || msg.index < 0 || msg.index >= len(m.form.fields) || !m.form.fields[msg.index].secret {
			clear(msg.value)
			return m, nil
		}
		if msg.err == nil {
			same := bytes.Equal(m.form.fields[msg.index].value, msg.value)
			clear(m.form.fields[msg.index].value)
			m.form.fields[msg.index].value = msg.value
			if !same {
				m.form.changed(msg.index)
			}
		} else if errors.Is(msg.err, errSecretCancelled) {
			clear(msg.value)
			if m.command != nil {
				m.back()
				trigger := "secret"
				var cancel secretCancelError
				if errors.As(msg.err, &cancel) {
					trigger += "-" + cancel.reason
				}
				m.command.Cancel(trigger)
				return m, tea.Quit
			}
			m.message = "Secret entry cancelled; the value was not changed. Press Enter to retry."
		} else {
			clear(msg.value)
			m.message = "Secret entry could not be read; the stored value was not changed."
		}
		return m, nil
	case tea.PasteMsg:
		if m.working || m.hiddenFocus() {
			m.note(ownercommand.HiddenInput)
		} else {
			m.note("paste")
		}
		if m.working {
			return m, nil
		}
		if m.form != nil && m.form.focus < len(m.form.fields) && m.form.fields[m.form.focus].secret {
			return m, nil
		}
		if m.form != nil {
			m.form.insert(msg.Content)
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func isJackCommandAction(action string) bool {
	return strings.HasPrefix(action, "jack-") || action == "confirm-jack-binding" || action == "retry-jack-binding" || action == "remove-jack-binding"
}
func (m *Model) openApprovals() {
	if m.approvalCWD == "" {
		cwd, err := os.Getwd()
		if err != nil {
			m.message = "scan_unavailable"
			return
		}
		m.approvalCWD = cwd
	}
	if m.approvals == nil {
		m.approvals = approvals.New(nil, m.approvalCWD)
	}
	m.approvalsRevision = m.status.Database.Revision
	m.approvals.SetRecords(m.metadata.Approvals)
	m.approvals.Refresh()
}

func (m *Model) handleApprovalsKey(name string) (tea.Model, tea.Cmd) {
	if m.approvals == nil {
		m.message = "scan_unavailable"
		return m, nil
	}
	entries := m.approvals.Entries()
	switch name {
	case "esc", "escape", "left":
		if m.approvals.ArmedAction() != "" {
			m.approvals.Cancel()
			m.message = m.approvals.Message()
			return m, nil
		}
		m.approvals.ClearMessage()
		m.back()
	case "up":
		if len(entries) != 0 {
			i := m.approvals.Cursor() - 1
			if m.approvals.Cursor() < 0 || i < 0 {
				i = len(entries) - 1
			}
			m.approvals.Select(i)
		}
	case "down":
		if len(entries) != 0 {
			m.approvals.Select((m.approvals.Cursor() + 1) % len(entries))
		}
	case "a":
		m.approvals.Arm()
		if m.approvals.ArmedAction() != "" {
			m.approvalArmRevision = m.approvalsRevision
		}
	case "r":
		m.approvals.Reject()
	case "x":
		m.approvals.Revoke()
		if m.approvals.ArmedAction() != "" {
			m.approvalArmRevision = m.approvalsRevision
		}
	case "n":
		m.approvals.Cancel()
	case "enter", "y":
		switch m.approvals.ArmedAction() {
		case "approve", "revoke":
			mut, ok := m.approvals.Pending()
			if !ok {
				m.message = m.approvals.Message()
				if m.message == "" {
					m.message = "confirmation_required"
				}
				return m, nil
			}
			if err := m.approvals.CheckPin(); err != nil {
				m.message = m.approvals.Message()
				return m, nil
			}
			m.working = true
			scoped := scopeBackend(m.backend, m.approvalArmRevision, 0)
			return m, func() tea.Msg {
				ops, ok := scoped.(interface {
					ApproveApplication(ownerpacket.ApprovalChange) error
					RevokeApplication(ownerpacket.ApprovalChange) error
				})
				if !ok {
					return operationMsg{action: "approvals", err: errors.New("approval_failed")}
				}
				return operationMsg{action: "approvals", err: approvals.WriteBackend(mut, ops)}
			}
		case "reject":
			_ = m.approvals.RejectConfirm()
			m.message = m.approvals.Message()
		default:
			if _, ok := m.approvals.Pending(); !ok {
				if m.approvals.Message() == "" {
					m.message = "confirmation_required"
				} else {
					m.message = m.approvals.Message()
				}
				return m, nil
			}
		}
	default:
		m.approvals.ClearMessage()
	}
	if m.approvals.Message() != "" {
		m.message = m.approvals.Message()
	} else {
		m.message = ""
	}
	return m, nil
}

// moved counts a form focus move for the command's failure report.
func (m *Model) moved() {
	if m.command != nil {
		m.command.Moves++
	}
}

// note records an event of a fixed vocabulary in the command's failure trace.
func (m *Model) note(event string) {
	if m.command != nil {
		m.command.Note(event)
	}
}

// keyEvent names a key for the failure trace; printable keys never keep their
// text, only their class: a typed rune, an alt or ctrl chord (what a terminal
// reply parsed as keys looks like) or any other key.
func keyEvent(name string) string {
	switch name {
	case "tab", "shift+tab", "enter", "esc", "escape", "ctrl+c", "left", "right", "up", "down", "backspace":
		return name
	}
	switch {
	case strings.HasPrefix(name, "alt+"):
		return "alt-key"
	case strings.HasPrefix(name, "ctrl+"):
		return "ctrl-key"
	case utf8.RuneCountInString(name) == 1:
		return "rune"
	}
	return "key"
}

var traceTextClasses atomic.Bool

// TraceTextClasses adds the character class of text typed into visible fields to
// the failure trace. Only tests call it.
func TraceTextClasses(on bool) { traceTextClasses.Store(on) }

// traceKey records a key press. On a hidden field and while working only
// navigation keys keep a name.
func (m *Model) traceKey(key tea.KeyPressMsg) {
	if (m.working || m.hiddenFocus()) && !navigationKey(key) {
		m.note(ownercommand.HiddenInput)
		return
	}
	event := keyTrace(key)
	if m.working {
		event += "!"
	}
	m.note(event)
}

func navigationKey(key tea.KeyPressMsg) bool {
	switch keyEvent(key.String()) {
	case "tab", "shift+tab", "enter", "esc", "escape", "ctrl+c", "left", "right", "up", "down":
		return key.Text == ""
	}
	return false
}

func (m *Model) hiddenFocus() bool {
	return m.form != nil && m.form.focus < len(m.form.fields) && m.form.fields[m.form.focus].secret
}

// keyTrace is keyEvent for a key press, with two additions for the failure
// trace: text-bearing keys are "rune", plus the character class of their text
// only under TraceTextClasses, and a special key that keyEvent only classes as "key" (a lone
// modifier or function key a terminal reported) keeps its fixed table name, for
// example "key-leftshift". Printable keys with modifiers stay the bare class
// "key" so no typed character reaches the trace.
func keyTrace(key tea.KeyPressMsg) string {
	if key.Text != "" && key.Text != " " {
		if !traceTextClasses.Load() {
			return "rune"
		}
		return "rune-" + textClass(key.Text)
	}
	event := keyEvent(key.String())
	if event != "key" {
		return event
	}
	switch {
	case key.Code == ' ':
		return "space"
	case key.Code <= unicode.MaxRune:
		return event
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '-' {
			return r
		}
		return -1
	}, strings.ToLower(key.String()))
	if name == "" || len(name) > 24 {
		return event
	}
	return event + "-" + name
}

// textClass names the character class of typed text for the failure trace: d
// digits, l lower case, u upper case, p punctuation or symbols, s space, and m
// for text of mixed classes. It never keeps the text itself.
func textClass(text string) string {
	class := ""
	for _, r := range text {
		next := "p"
		switch {
		case unicode.IsDigit(r):
			next = "d"
		case unicode.IsLower(r):
			next = "l"
		case unicode.IsUpper(r):
			next = "u"
		case unicode.IsSpace(r):
			next = "s"
		}
		if class != "" && class != next {
			return "m"
		}
		class = next
	}
	return class
}

// secretEvent names the outcome of a hidden secret read for the failure trace.
func secretEvent(err error) string {
	var cancel secretCancelError
	switch {
	case err == nil:
		return "secret-ok"
	case errors.Is(err, errSecretDrainFailed):
		return "secret-drain-failed"
	case errors.As(err, &cancel):
		return "secret-cancel-" + cancel.reason
	case errors.Is(err, errSecretCancelled):
		return "secret-cancel"
	}
	return "secret-error"
}

func (m *Model) handleKey(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	name := key.String()
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
		if m.working {
			m.traceKey(key)
			return m, nil
		}
		switch name {
		case "r":
			m.working = true
			op := *m
			op.backend = scopeBackend(m.backend, m.backend.Status().Database.Revision, 0)
			return m, func() tea.Msg {
				err := op.perform(&form{action: "retry-jack-binding"})
				kid := ""
				if op.jackController != nil {
					kid = op.jackController.KID()
				}
				return operationMsg{action: "retry-jack-binding", err: err, kid: kid}
			}
		case "a":
			kid := m.abandonJack()
			m.message = "Pending MCP-JACK save abandoned."
			if m.command != nil {
				m.command.Err = ownercommand.SafeKIDError{KID: kid, Cancelled: true}
				return m, tea.Quit
			}
			return m, nil
		default:
			m.message = "MCP-JACK save is pending; press R to retry saving only or A to abandon."
			return m, nil
		}
	}
	m.traceKey(key)
	// A key that outruns the result of a hidden read must not open another one.
	if m.working || m.form != nil && m.form.reading {
		return m, nil
	}
	if m.command != nil && (name == "ctrl+c" || name == "esc" || name == "escape" || (name == "left" && m.form == nil) || (name == "enter" && m.form != nil && m.form.focus == len(m.form.fields)+1)) {
		kid := m.abandonJack()
		trigger := "ctrl-c"
		switch name {
		case "esc", "escape":
			trigger = "esc"
		case "left":
			trigger = "left"
		case "enter":
			trigger = "cancel-button"
		}
		m.back()
		m.command.Cancel(trigger)
		if safeCommandKID(kid) != "" {
			m.command.Err = ownercommand.SafeKIDError{KID: kid, Cancelled: true}
		}
		return m, tea.Quit
	}
	if name == "ctrl+c" {
		if m.form != nil || m.at.screen == importScreen {
			m.back()
			return m, nil
		}
		return m, m.requestClose()
	}
	if m.form != nil {
		switch name {
		case "esc", "escape":
			if m.jackController != nil && m.jackController.Status() == ownerjackflow.StateStaged {
				m.jackController.Abandon()
				m.jackController = nil
			}
			m.back()
		case "tab", "down":
			m.form.move(1)
			m.moved()
		case "shift+tab", "up":
			m.form.move(-1)
			m.moved()
		case "backspace":
			if m.form.focus >= len(m.form.fields) || !m.form.fields[m.form.focus].secret {
				m.form.backspace()
			}
		case "enter":
			if m.form.focus == len(m.form.fields)+1 {
				if m.jackController != nil && m.jackController.Status() == ownerjackflow.StateStaged {
					m.jackController.Abandon()
					m.jackController = nil
				}
				m.back()
			} else if m.form.focus == len(m.form.fields) {
				return m, m.applyForm()
			} else if m.form.fields[m.form.focus].secret {
				m.note("secret-start")
				m.form.reading = true
				return m, secretReadCommand(m.form, m.form.focus, m.form.fields[m.form.focus].limit, m.readSecret)
			} else {
				m.form.move(1)
				m.moved()
			}
		default:
			if m.form.focus >= len(m.form.fields) || !m.form.fields[m.form.focus].secret {
				m.form.insert(key.Text)
			}
		}
		return m, nil
	}
	if m.at.screen == approvalsScreen {
		return m.handleApprovalsKey(name)
	}
	items := m.items()
	if len(items) == 0 {
		m.cursor = 0
	} else if m.cursor >= len(items) {
		m.cursor = len(items) - 1
	}
	if m.reselect {
		switch name {
		case "up", "down", "left", "esc", "escape":
			m.clearReselect()
		case "enter", "right":
			m.message = reselectMessage
			return m, nil
		}
	}
	switch name {
	case "esc", "escape", "left":
		m.back()
	case "up":
		if len(items) != 0 {
			m.cursor = (m.cursor + len(items) - 1) % len(items)
		}
	case "down":
		if len(items) != 0 {
			m.cursor = (m.cursor + 1) % len(items)
		}
	case "enter", "right":
		if len(items) != 0 {
			return m, m.activate(items[m.cursor], name == "enter")
		}
	}
	return m, nil
}

func (m *Model) View() tea.View {
	var out strings.Builder
	out.WriteString("ssjack — owner database\n")
	description := m.describe() + m.status.Database.SSH.Display()
	out.WriteString(description + "\n")
	if m.form != nil {
		out.WriteString(escaped(m.form.action) + "\n\n")
		if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
			out.WriteString("[Retry save only: press R; A abandons; no enrollment will be repeated]\n")
		}
		if m.form.scopeLabel != "" {
			out.WriteString(m.form.scopeLabel + "\n")
		}
		for i, current := range m.form.fields {
			marker := "  "
			if m.form.focus == i {
				marker = "> "
			}
			if m.form.hidden(i) {
				continue
			}
			out.WriteString(marker + current.label + ": " + m.form.display(i) + "\n")
			if m.form.focus == i {
				out.WriteString("  " + current.help + "\n")
			}
			if m.form.weakSecret(i) {
				out.WriteString("  " + weakSecretWarning + "\n")
			}
		}
		for i, label := range []string{"[Apply]", "[Cancel]"} {
			marker := "  "
			if m.form.focus == len(m.form.fields)+i {
				marker = "> "
			}
			out.WriteString(marker + label + "\n")
		}
	} else if m.at.screen == approvalsScreen {
		out.WriteString("Application approvals\n")
		if m.approvals != nil {
			for i, entry := range m.approvals.Entries() {
				marker := "  "
				if m.approvals.Cursor() == i {
					marker = "> "
				}
				status := map[approvals.Status]string{approvals.StatusCandidate: "candidate", approvals.StatusApproved: "approved", approvals.StatusRejected: "rejected", approvals.StatusChanged: "changed", approvals.StatusUnsafe: "unsafe"}[entry.Status]
				name := entry.Name
				if !entry.NameSafe {
					name = "name_unprintable"
				}
				path := entry.DisplayPath
				if entry.OutsideWorkdir {
					path = "outside_working_folder"
				} else if !entry.PathSafe {
					path = "path_unprintable"
				}
				line := marker + status + " name=" + name + " path=" + path
				if entry.DisplayHash != "" {
					line += " hash=" + entry.DisplayHash
				}
				if entry.DisplayApprovedHash != "" {
					line += " approved_hash=" + entry.DisplayApprovedHash
				}
				if entry.Reason != "" {
					line += " reason=" + entry.Reason
				}
				out.WriteString(line + "\n")
			}
			if msg := m.approvals.Message(); msg != "" {
				out.WriteString(msg + "\n")
			}
		}
		out.WriteString("\nUp/Down select · a approve · r reject · x revoke · Enter/y confirm · Esc/n cancel\n")
	} else {
		items := m.items()
		rows := m.height - 12 - strings.Count(description, "\n")
		if rows < 3 {
			rows = 3
		}
		start := m.cursor - rows + 1
		if start < 0 {
			start = 0
		}
		for i := start; i < len(items) && i < start+rows; i++ {
			entry := items[i]
			marker := "  "
			if m.cursor == i {
				marker = "> "
			}
			out.WriteString(marker + entry.label + "\n")
		}
	}
	out.WriteString("\nTab/Arrows: move · Enter: select · Esc: back/cancel · Ctrl+C: cancel/exit\n")
	switch {
	case !m.ready:
		out.WriteString("Persistence: loading metadata\n")
	case m.status.Database.Err != nil || m.status.Err != nil:
		out.WriteString("Persistence: ERROR — use Pending change to retry or reconcile.\n")
	case m.status.Busy || m.status.Database.Pending:
		out.WriteString("Persistence: saving\n")
	case m.status.Pending:
		out.WriteString("Persistence: pending owner decision; no automatic replay\n")
	default:
		out.WriteString("Persistence: saved\n")
	}
	if line := m.importLine(); line != "" {
		out.WriteString(line + "\n")
	}
	if m.jackController != nil && m.jackController.Status() == ownerjackflow.StatePendingSave {
		out.WriteString("[Retry save only: press R; A abandons; no enrollment will be repeated]\n")
	}
	if m.working {
		out.WriteString("Working; please wait.\n")
	}
	if m.message != "" {
		out.WriteString(m.message + "\n")
	}
	view := tea.NewView(out.String())
	view.AltScreen = true
	return view
}
