package secretjobs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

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

// TestModelReadsTheMarkInPlaceOfTheValue: from the command with a placeholder to
// what the model reads, byte for byte, in both streams.
func TestModelReadsTheMarkInPlaceOfTheValue(t *testing.T) {
	inserted := value + " of box"
	print := func(_ context.Context, _, command string, stdout, stderr io.Writer) (int, error) {
		// Written in pieces, so that the value is split between two writes.
		for _, stream := range []struct {
			io.Writer
			text string
		}{{stdout, "out<" + command + ">\xfe"}, {stderr, "err<" + command + ">"}} {
			for text := stream.text; text != ""; {
				n := min(7, len(text))
				if _, err := io.WriteString(stream, text[:n]); err != nil {
					return -1, err
				}
				text = text[n:]
			}
		}
		return 3, nil
	}
	empty, err := outputguard.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	known, err := outputguard.New([][]byte{[]byte(inserted)})
	if err != nil {
		t.Fatal(err)
	}
	live := func(mask bool) *remote.Manager {
		return remote.NewAdmittedManager(t.Context(), []string{"box"}, Admission(func(context.Context, string, string) (remote.AdmittedOperation, error) {
			return remote.AdmittedOperation{Runner: print, Guard: empty}, nil
		}, source, mask))
	}
	guarded := remote.NewGuardedManager(t.Context(), []string{"box"}, Runner(print, source), func(context.Context) (*outputguard.Snapshot, error) { return known, nil })
	for name, c := range map[string]struct {
		manager *remote.Manager
		shown   string
	}{
		"live account":    {live(true), outputguard.Marker},
		"filter is off":   {live(false), inserted},
		"proxied account": {guarded, outputguard.Marker},
	} {
		t.Run(name, func(t *testing.T) {
			defer c.manager.Close()
			started, err := c.manager.Start(remote.StartInput{Target: "box", Command: "a {{KEY}} b {{OTHER}} {{KEY}}"})
			if err != nil {
				t.Fatal(err)
			}
			line := "a " + c.shown + " b {{OTHER}} " + c.shown
			wantOut, wantErr := "out<"+line+">\xfe", "err<"+line+">"
			var out remote.ReadOutput
			for deadline := time.Now().Add(10 * time.Second); !out.Done; time.Sleep(5 * time.Millisecond) {
				if out, err = c.manager.Read(remote.ReadInput{JobID: started.JobID}); err != nil || time.Now().After(deadline) {
					t.Fatalf("read: %+v %v", out, err)
				}
			}
			if out.ExitCode != 3 || out.Error != "" || string(out.Stdout) != wantOut || string(out.Stderr) != wantErr ||
				out.StdoutOffset != int64(len(wantOut)) || out.StderrOffset != int64(len(wantErr)) {
				t.Fatalf("read %q and %q, want %q and %q; %+v", out.Stdout, out.Stderr, wantOut, wantErr, out)
			}
		})
	}
}
