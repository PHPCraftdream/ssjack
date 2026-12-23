package debugmode

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

const value = "synthetic-debug-value"

func TestDebugPasswordIsAcceptedOnlyAsTheFirstArgument(t *testing.T) {
	t.Cleanup(func() { _, _ = Consume(nil) })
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
