package ownercommand

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

var (
	ErrCancelled  = errors.New("owner command cancelled; no automatic retry")
	ErrOperation  = errors.New("owner command failed or remains incomplete; inspect persistence and pending recovery before retrying")
	ErrIncomplete = errors.New("owner command ended without completing or being cancelled; inspect the terminal transcript")
)

// SafeKIDError carries only a verified/generated KID and a fixed command identity.
// Cancelled distinguishes deliberate cancellation after enrollment from failure.
type SafeKIDError struct {
	KID       string
	Cancelled bool
}

func (e SafeKIDError) Error() string {
	kid := safeKID(e.KID)
	if kid == "" {
		if e.Cancelled {
			return ErrCancelled.Error()
		}
		return ErrOperation.Error()
	}
	if e.Cancelled {
		return "owner command cancelled after enrollment (KID " + kid + "); no automatic retry"
	}
	return "owner command failed or remains incomplete (KID " + kid + "); inspect persistence and pending recovery before retrying; if enrollment was attempted, ask the gateway administrator to remove this KID if it was registered and to revoke the invite if it is still unused"
}

func (e SafeKIDError) Is(target error) bool {
	if target == ErrOperation {
		return true
	}
	return e.Cancelled && target == ErrCancelled
}

func safeKID(kid string) string {
	if kid == "" || len(kid) > 128 {
		return ""
	}
	for _, r := range kid {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return ""
		}
	}
	return kid
}

// traceLimit bounds the event trace so a failure line stays short enough to
// survive terminal wrapping.
const traceLimit = 16

// HiddenInput stands for any run of input to a hidden field or a busy form. It
// is recorded without a count or a time.
const HiddenInput = "hidden-input"

// CancelError is ErrCancelled plus the fixed trigger that ended the command,
// the number of focus moves before it and the recent event trace, so a failure
// report can tell a deliberate key from a terminal artefact. It never carries input.
type CancelError struct {
	Cause string
	Moves int
	Trace string
}

func (e CancelError) Error() string        { return ErrCancelled.Error() }
func (e CancelError) Is(target error) bool { return target == ErrCancelled }

// IncompleteError is ErrIncomplete plus the recent event trace.
type IncompleteError struct{ Trace string }

func (e IncompleteError) Error() string        { return ErrIncomplete.Error() }
func (e IncompleteError) Is(target error) bool { return target == ErrIncomplete }

// State belongs to one terminal model, not to a background worker.
type State struct {
	Request  Request
	Finished bool
	Err      error
	Moves    int // Form focus moves handled so far.

	started time.Time
	trace   []traceEntry
}

// traceEntry is one event, or a run of identical consecutive events, with the
// milliseconds since the first event at its first and last occurrence.
type traceEntry struct {
	event       string
	count       int
	first, last int64
}

// Note records one event of a fixed vocabulary (form start, key names, secret
// read start and result) with the milliseconds since the first event, which is
// the form start when the terminal model noted it. Identical
// consecutive events merge into one entry. It keeps the last traceLimit
// entries and never receives input text.
func (s *State) Note(event string) {
	now := time.Now()
	if s.started.IsZero() {
		s.started = now
	}
	at := now.Sub(s.started).Milliseconds()
	if n := len(s.trace); n > 0 && s.trace[n-1].event == event {
		if event == HiddenInput {
			return
		}
		s.trace[n-1].count++
		s.trace[n-1].last = at
		return
	}
	if len(s.trace) == traceLimit {
		copy(s.trace, s.trace[1:])
		s.trace = s.trace[:traceLimit-1]
	}
	s.trace = append(s.trace, traceEntry{event: event, count: 1, first: at, last: at})
}

// events renders "name@ms", a run as "name-xN@first" or "name-xN@first-last".
func (s *State) events() string {
	parts := make([]string, len(s.trace))
	for i, entry := range s.trace {
		part := entry.event
		if part == HiddenInput {
			parts[i] = part
			continue
		}
		if entry.count > 1 {
			part += "-x" + strconv.Itoa(entry.count)
		}
		part += "@" + strconv.FormatInt(entry.first, 10)
		if entry.last != entry.first {
			part += "-" + strconv.FormatInt(entry.last, 10)
		}
		parts[i] = part
	}
	return strings.Join(parts, ",")
}

// Cancel ends the command as a deliberate cancellation caused by trigger.
func (s *State) Cancel(trigger string) {
	s.Err = CancelError{Cause: trigger, Moves: s.Moves, Trace: s.events()}
}

func (s *State) Result() error {
	if !s.Finished && s.Err == nil {
		return IncompleteError{Trace: s.events()}
	}
	return s.Err
}
