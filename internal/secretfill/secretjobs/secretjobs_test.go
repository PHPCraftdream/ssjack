package secretjobs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/remote"
)

const value = "synthetic secret value"

func source(profile string) (map[string][]byte, error) {
	if profile == "broken" {
		return nil, errors.New("synthetic private reason")
	}
	return map[string][]byte{"KEY": []byte(value + " of " + profile)}, nil
}

func TestJobGetsTheValueAndTheModelTheMark(t *testing.T) {
	var ran string
	echo := func(_ context.Context, _, command string, stdout, _ io.Writer) (int, error) {
		ran = command
		_, err := io.WriteString(stdout, command)
		return 0, err
	}
	empty, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []bool{true, false} {
		var shown string
		admit := Admission(func(_ context.Context, _, command string) (remote.AdmittedOperation, error) {
			shown = command
			return remote.AdmittedOperation{Runner: echo, Guard: empty}, nil
		}, source, mask)
		for command, want := range map[string]string{"use {{KEY}} {{OTHER}}": "use " + value + " of box {{OTHER}}", "plain": "plain"} {
			operation, err := admit(t.Context(), "box", command)
			if err != nil || shown != command {
				t.Fatalf("admission got %q, %v", shown, err)
			}
			var out bytes.Buffer
			w, err := outputguard.NewWriter(operation.Guard, &out)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := operation.Runner(t.Context(), "box", command, w, io.Discard); err != nil || w.Close() != nil || ran != want {
				t.Fatalf("ran %q, want %q, %v", ran, want, err)
			}
			if leaked := bytes.Contains(out.Bytes(), []byte(value)); leaked == mask && command != "plain" {
				t.Fatalf("mask=%t output %q", mask, out.String())
			}
		}
		if _, err := admit(t.Context(), "broken", "{{KEY}}"); !errors.Is(err, remote.ErrAdmission) {
			t.Fatalf("unavailable secrets: %v", err)
		}
	}
	if _, err := Runner(echo, source)(t.Context(), "box", "a {{KEY}}", io.Discard, io.Discard); err != nil || ran != "a "+value+" of box" {
		t.Fatalf("runner: %q, %v", ran, err)
	}
	ran = ""
	if _, err := Runner(echo, source)(t.Context(), "broken", "x", io.Discard, io.Discard); !errors.Is(err, remote.ErrAdmission) || ran != "" {
		t.Fatalf("runner without secrets ran %q, %v", ran, err)
	}
	if Runner(nil, source) != nil || Runner(echo, nil) == nil {
		t.Fatal("a missing part changed the runner")
	}
}
