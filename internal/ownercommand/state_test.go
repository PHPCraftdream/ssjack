package ownercommand

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestSafeKIDErrorUsesFixedMessagesAndErrorIdentities(t *testing.T) {
	for _, tc := range []struct {
		err       SafeKIDError
		want      string
		cancelled bool
	}{
		{SafeKIDError{KID: "safe-kid"}, "owner command failed or remains incomplete (KID safe-kid); inspect persistence and pending recovery before retrying; if enrollment was attempted, ask the gateway administrator to remove this KID if it was registered and to revoke the invite if it is still unused", false},
		{SafeKIDError{KID: "safe-kid", Cancelled: true}, "owner command cancelled after enrollment (KID safe-kid); no automatic retry", true},
	} {
		if got := tc.err.Error(); got != tc.want || !errors.Is(tc.err, ErrOperation) || errors.Is(tc.err, ErrCancelled) != tc.cancelled {
			t.Fatalf("Error()=%q, wrong identity for %#v", got, tc.err)
		}
	}
	if got := (SafeKIDError{KID: "secret invite=synthetic"}).Error(); got != ErrOperation.Error() || strings.Contains(got, "synthetic") {
		t.Fatalf("invalid KID leaked in %q", got)
	}
}

func TestStateResultSeparatesCancelFromUnfinished(t *testing.T) {
	failure := errors.New("synthetic failure")
	for name, tc := range map[string]struct {
		state State
		want  error
	}{
		"finished":            {State{Finished: true}, nil},
		"explicit cancel":     {State{Err: ErrCancelled}, ErrCancelled},
		"failure":             {State{Err: failure}, failure},
		"quit without result": {State{}, ErrIncomplete},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.state.Result(); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("Result()=%v want %v", got, tc.want)
			}
		})
	}
}

func TestStateTraceKeepsTheLastEventsInOrder(t *testing.T) {
	var state State
	for i := 0; i < traceLimit+4; i++ {
		state.Note("k" + strconv.Itoa(i))
	}
	state.Cancel("esc")
	var cancel CancelError
	if !errors.As(state.Result(), &cancel) {
		t.Fatal("Result() is not a CancelError")
	}
	events := strings.Split(cancel.Trace, ",")
	if len(events) != traceLimit {
		t.Fatalf("trace holds %d events, want %d: %q", len(events), traceLimit, cancel.Trace)
	}
	for i, event := range events {
		name, millis, ok := strings.Cut(event, "@")
		if _, err := strconv.ParseInt(millis, 10, 64); !ok || err != nil || name != "k"+strconv.Itoa(i+4) {
			t.Fatalf("event %d is %q, want k%d@<ms>", i, event, i+4)
		}
	}
	var unfinished State
	unfinished.Note("tab")
	var incomplete IncompleteError
	err := unfinished.Result()
	if !errors.Is(err, ErrIncomplete) || !errors.As(err, &incomplete) || !strings.HasPrefix(incomplete.Trace, "tab@") {
		t.Fatalf("Result()=%#v want an IncompleteError with the trace", err)
	}
}

func TestStateCancelCarriesTriggerAndMoves(t *testing.T) {
	state := State{Moves: 2}
	state.Cancel("esc")
	err := state.Result()
	var cancel CancelError
	if !errors.Is(err, ErrCancelled) || !errors.As(err, &cancel) || cancel.Cause != "esc" || cancel.Moves != 2 {
		t.Fatalf("Result()=%#v want a CancelError{esc, 2} that is ErrCancelled", err)
	}
	if err.Error() != ErrCancelled.Error() {
		t.Fatalf("Error()=%q want %q", err.Error(), ErrCancelled.Error())
	}
}

func TestStateTraceRecordsHiddenInputWithoutCountOrTime(t *testing.T) {
	var state State
	state.Note("tab")
	state.Note(HiddenInput)
	state.Note(HiddenInput)
	if got := state.events(); !strings.HasSuffix(got, ","+HiddenInput) || strings.Count(got, HiddenInput) != 1 {
		t.Fatalf("trace %q describes hidden input", got)
	}
}

func TestStateTraceMergesRunsOfIdenticalEvents(t *testing.T) {
	var state State
	state.Note("tab")
	for i := 0; i < 10; i++ {
		state.Note("key-leftshift")
	}
	state.Note("tab")
	state.Note("enter")
	events := strings.Split(state.events(), ",")
	if len(events) != 4 || !strings.HasPrefix(events[0], "tab@") || !strings.HasPrefix(events[1], "key-leftshift-x10@") || !strings.HasPrefix(events[2], "tab@") || !strings.HasPrefix(events[3], "enter@") {
		t.Fatalf("trace %q did not merge the run into one counted entry", state.events())
	}
	var long State
	for i := 0; i < traceLimit*3; i++ {
		long.Note("rune")
	}
	if got := long.events(); strings.Contains(got, ",") || !strings.HasPrefix(got, "rune-x"+strconv.Itoa(traceLimit*3)+"@") {
		t.Fatalf("a long run is not one entry: %q", got)
	}
}
