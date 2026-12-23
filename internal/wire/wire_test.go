package wire

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 2 {
		p = p[:2]
	}
	return w.Buffer.Write(p)
}

func TestFraming(t *testing.T) {
	var out shortWriter
	want := Auth{Version: 2, Session: "session", Token: "a"}
	if err := Write(&out, want); err != nil {
		t.Fatal(err)
	}
	var got Auth
	if err := Read(&out, &got); err != nil || got != want {
		t.Fatalf("got %+v, error %v", got, err)
	}
}

func TestRejectInvalidFrames(t *testing.T) {
	for _, size := range []uint32{0, MaxFrame + 1, ^uint32(0)} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		if err := Read(bytes.NewReader(header[:]), new(Auth)); err == nil {
			t.Fatalf("accepted size %d", size)
		}
	}
	if err := Read(bytes.NewReader([]byte{0, 0, 0, 5, '{'}), new(Auth)); err == nil {
		t.Fatal("accepted a truncated message")
	}
	if err := Write(io.Discard, strings.Repeat("x", MaxFrame)); err == nil {
		t.Fatal("accepted an oversized message")
	}
}

func TestTokens(t *testing.T) {
	a, err := RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := RandomToken()
	if err != nil || len(a) != 64 || len(b) != 64 || a == b {
		t.Fatal("tokens must be independent 256-bit values")
	}
}

func TestWriteRefusesOversizedObjectFrame(t *testing.T) {
	big := Auth{Version: 2, Session: strings.Repeat("x", MaxFrame), Token: "a"}
	encoded, err := Encode(big)
	if err != nil {
		t.Fatal("valid object envelope failed to encode")
	}
	if len(encoded) <= MaxFrame {
		t.Fatal("test envelope did not cross the wire frame maximum")
	}
	var sink bytes.Buffer
	if err := Write(&sink, big); err == nil {
		t.Fatal("accepted an oversized object frame")
	}
	if sink.Len() != 0 {
		t.Fatalf("oversized frame emitted %d bytes before rejection", sink.Len())
	}
}

func TestReadRejectsFrameSizeBeforeReadingBody(t *testing.T) {
	big := Auth{Version: 2, Session: strings.Repeat("x", MaxFrame), Token: "a"}
	encoded, err := Encode(big)
	if err != nil {
		t.Fatalf("valid oversized object failed to encode: %v", err)
	}
	if len(encoded) <= MaxFrame {
		t.Fatal("fixture did not cross the wire frame maximum")
	}
	var frame bytes.Buffer
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(encoded)))
	frame.Write(header[:])
	frame.WriteString(encoded)
	if err := Read(&frame, new(Auth)); err == nil {
		t.Fatal("frame beyond the wire maximum was not refused although its valid body was fully present")
	}
	if frame.Len() != len(encoded) {
		t.Fatal("size refusal did not happen before the body was read")
	}
}

// Text of any form has to pass: a refused frame used to end the session.
func TestNestedTextWithTrailingSpacesPasses(t *testing.T) {
	type input struct {
		Command string `json:"command"`
	}
	for _, command := range []string{"plain", "cat <<E\nline \nE", "a\t\nb\n", "((\n x \n", "x \n)", "\n \n", "last "} {
		data, err := Encode(input{command})
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		var frame bytes.Buffer
		if err := Write(&frame, Request{Operation: "start", Data: data}); err != nil {
			t.Errorf("%q: request: %v", command, err)
			continue
		}
		var request Request
		var got input
		if err := Read(&frame, &request); err != nil || request.Operation != "start" || request.Data != data || Decode(request.Data, &got) != nil || got.Command != command {
			t.Errorf("%q: request came as %+v, %v", command, request, err)
		}
		for _, sent := range []Reply{{OK: true, Data: data}, {Error: command}} {
			frame.Reset()
			if err := Write(&frame, sent); err != nil {
				t.Errorf("%q: reply: %v", command, err)
				continue
			}
			var reply Reply
			if err := Read(&frame, &reply); err != nil || reply != sent {
				t.Errorf("%q: reply came as %+v, %v", command, reply, err)
			}
		}
	}
}
