package debugmode

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

const value = "synthetic-debug-value"

func TestDebugPasswordIsAcceptedOnlyAsTheFirstArgument(t *testing.T) {
	t.Cleanup(func() { _, _ = Consume(nil) })
	t.Setenv(Switch, "true")
	var shown bytes.Buffer
	out, err := consume([]string{Option + "=" + value, "vault", "list"}, &shown)
	if err != nil || !slices.Equal(out, []string{"vault", "list"}) || !Scripted() {
		t.Fatalf("leading option was not taken: %q %v", out, err)
	}
	if shown.String() != Warning || strings.Contains(shown.String(), value) {
		t.Fatal("the fixed warning was not shown")
	}
	first, ok := Password()
	clear(first)
	second, _ := Password()
	if !ok || string(second) != value {
		t.Fatal("password is not a reusable copy")
	}
	for name, args := range map[string][]string{
		"later":       {"vault", Option + "=" + value},
		"child":       {"harness", "--", Option + "=" + value},
		"repeated":    {Option + "=" + value, Option + "=" + value},
		"single dash": {Option[1:] + "=" + value},
		"separate":    {Option, value},
		"empty":       {Option + "="},
		"oversized":   {Option + "=" + strings.Repeat("x", maximum+1)},
	} {
		shown.Reset()
		t.Setenv(Switch, "true")
		out, err := consume(args, &shown)
		if err == nil || out != nil || Scripted() || shown.Len() != 0 || strings.Contains(err.Error(), value) {
			t.Fatalf("%s was not refused safely: %v", name, err)
		}
	}
}

func TestOrdinaryArgumentsLeaveTheModeOff(t *testing.T) {
	args := []string{"--vault", "file", "vault", "list"}
	var shown bytes.Buffer
	if out, err := consume(args, &shown); err != nil || !slices.Equal(out, args) || shown.Len() != 0 {
		t.Fatalf("ordinary arguments changed: %q %v", out, err)
	}
	if secret, ok := Password(); ok || secret != nil || Scripted() {
		t.Fatal("scripted mode is on without the option")
	}
}

func TestDebugPasswordNeedsTheEnvironmentSwitch(t *testing.T) {
	t.Cleanup(func() { _, _ = Consume(nil) })
	for _, setting := range []string{"", "1", "TRUE", "yes", "false"} {
		t.Setenv(Switch, setting)
		var shown bytes.Buffer
		out, err := consume([]string{Option + "=" + value, "list"}, &shown)
		if err == nil || out != nil || Scripted() || shown.Len() != 0 || strings.Contains(err.Error(), value) {
			t.Fatalf("%q enabled the option: %v", setting, err)
		}
	}
	t.Setenv(Switch, "true")
	if _, err := Consume([]string{"list"}); err != nil || Scripted() {
		t.Fatal("the switch alone enabled scripted mode")
	}
	if _, inherited := os.LookupEnv(Switch); inherited {
		t.Fatal("the switch stayed inheritable")
	}
}
