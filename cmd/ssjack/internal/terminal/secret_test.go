package terminal

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/debugmode"
)

type recorder func(string)

func (r recorder) Write(data []byte) (int, error) {
	r(string(data))
	return len(data), nil
}

func TestHiddenReadMutesBeforeThePromptAndAlwaysRestores(t *testing.T) {
	failure := errors.New("synthetic failure")
	for name, tc := range map[string]struct {
		mute, read, restore error
		want                []string
	}{
		"success":         {nil, nil, nil, []string{"mute", "prompt: ", "read", "\n", "restore"}},
		"read failure":    {nil, failure, nil, []string{"mute", "prompt: ", "read", "\n", "restore"}},
		"restore failure": {nil, nil, failure, []string{"mute", "prompt: ", "read", "\n", "restore"}},
		"mute failure":    {failure, nil, nil, []string{"mute"}},
	} {
		t.Run(name, func(t *testing.T) {
			var events []string
			note := func(event string) { events = append(events, event) }
			value := []byte("synthetic-value")
			secret, err := readHidden("prompt: ", recorder(note), func() (func() error, error) {
				note("mute")
				return func() error { note("restore"); return tc.restore }, tc.mute
			}, func() ([]byte, error) {
				note("read")
				return value, tc.read
			})
			if !slices.Equal(events, tc.want) {
				t.Fatalf("events = %q", events)
			}
			failed := tc.mute != nil || tc.read != nil || tc.restore != nil
			if failed != errors.Is(err, failure) || failed != (secret == nil) {
				t.Fatalf("unexpected outcome: %v", err)
			}
			if (tc.read != nil || tc.restore != nil) && !bytes.Equal(value, make([]byte, len(value))) {
				t.Fatal("a refused value was not wiped")
			}
		})
	}
}

func TestWeakNewSecretWarningIsFixedText(t *testing.T) {
	warning := func(secret string) string {
		var output bytes.Buffer
		warnWeakSecret(&output, []byte(secret))
		return output.String()
	}
	first := warning("x")
	for _, secret := range []string{"short-1", strings.Repeat("ab", 20), "абвгдежз"} {
		if got := warning(secret); got == "" || got != first {
			t.Fatalf("weak secret warning differs or is missing: %q", got)
		}
	}
	if got := warning("synthetic long passphrase"); got != "" {
		t.Fatalf("strong secret warned: %q", got)
	}
}

func TestVisibleInputReadsOneLineWithoutReadAhead(t *testing.T) {
	for _, ending := range []string{"\n", "\r\n"} {
		input := strings.NewReader("agent" + ending + "next secret\n")
		line, err := readVisibleLine(input, false)
		if err != nil || string(line) != "agent" {
			t.Fatalf("visible usage: %q %v", line, err)
		}
		remaining := make([]byte, input.Len())
		if _, err := input.Read(remaining); err != nil || string(remaining) != "next secret\n" {
			t.Fatal("visible input consumed the following prompt's input")
		}
	}
}

func TestVisibleInputBoundsAndDefaults(t *testing.T) {
	for _, tc := range []struct {
		text       string
		allowEmpty bool
		valid      bool
	}{
		{"\n", true, true},
		{"\r\n", true, true},
		{"\n", false, false},
		{"mcp\n", false, true},
		{"mcp", false, false},
		{strings.Repeat("x", 16384) + "\r\n", false, true},
		{strings.Repeat("x", 16385) + "\n", false, false},
	} {
		_, err := readVisibleLine(strings.NewReader(tc.text), tc.allowEmpty)
		if (err == nil) != tc.valid {
			t.Fatalf("visible input length %d allowEmpty=%t: %v", len(tc.text), tc.allowEmpty, err)
		}
	}
}

func TestScriptedModeAnswersPromptsWithoutATerminal(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = previous
		reader.Close()
		_, _ = debugmode.Consume(nil)
	})
	if _, err := writer.WriteString("synthetic-host\r\nsynthetic-answer\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := TerminalInput("Address: ", false); err == nil {
		t.Fatal("a piped secret prompt was answered without the debug option")
	}
	if _, err := VisibleInput("Confirm: ", false); err == nil {
		t.Fatal("a piped confirmation was accepted without the debug option")
	}
	t.Setenv(debugmode.Switch, "true")
	if _, err := debugmode.Consume([]string{debugmode.Option + "=synthetic-debug-value"}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		read func() ([]byte, error)
		want string
	}{
		// A new secret takes the password itself and leaves stdin untouched.
		{func() ([]byte, error) { return ConfirmedSecretFor("database secret") }, "synthetic-debug-value"},
		{func() ([]byte, error) { return TerminalInput("Address: ", false) }, "synthetic-host"},
		{func() ([]byte, error) { return VisibleInput("Confirm: ", false) }, "synthetic-answer"},
	} {
		if got, err := step.read(); err != nil || string(got) != step.want {
			t.Fatalf("scripted prompt returned %v", err)
		}
	}
	if _, err := TerminalInput("Address: ", true); err == nil {
		t.Fatal("exhausted input was accepted as an empty answer")
	}
}
