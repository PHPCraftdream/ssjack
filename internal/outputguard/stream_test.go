package outputguard

import (
	"bytes"
	"testing"
)

// reference masks the union of every occurrence, one marker per overlapping run.
func reference(patterns [][]byte, data []byte) []byte {
	var result []byte
	masked := 0
	for i := range data {
		longest := 0
		for _, pattern := range patterns {
			if len(pattern) > longest && bytes.HasPrefix(data[i:], pattern) {
				longest = len(pattern)
			}
		}
		if i >= masked {
			if longest == 0 {
				result = append(result, data[i])
			} else {
				result = append(result, Marker...)
			}
		}
		if longest != 0 {
			masked = max(masked, i+longest)
		}
	}
	return result
}

func TestEveryChunkSplitPreservesByteExactMergedMasking(t *testing.T) {
	cases := []struct {
		patterns [][]byte
		data     []byte
	}{
		{[][]byte{[]byte("secret")}, []byte("prefix secret suffix secret")},
		{[][]byte{[]byte("ab"), []byte("abc"), []byte("bc"), []byte("cd")}, []byte("abcdabc")},
		{[][]byte{[]byte("aa"), []byte("aaa"), []byte("aaaa")}, []byte("aaaaaaaaaaab")},
		{[][]byte{[]byte("abcd"), []byte("bc"), []byte("def")}, []byte("abcdefbc")},
		{[][]byte{[]byte{0xff, 0, 0xc0}, []byte("pásswörd")}, append([]byte{0xff, 0, 0xc0}, []byte(" pásswörd!")...)},
		{[][]byte{[]byte("secret"), []byte("x"), []byte("[REDACTED]")}, []byte("secret x")},
		{[][]byte{[]byte("secret"), nil, []byte("secret")}, []byte("secre")},
		{nil, []byte("unchanged bytes\x00\xff")},
	}
	for _, tc := range cases {
		snapshot, err := New(tc.patterns)
		if err != nil {
			t.Fatal(err)
		}
		want := reference(tc.patterns, tc.data)
		for split := 0; split <= len(tc.data); split++ {
			var output bytes.Buffer
			writer, err := NewWriter(snapshot, &output)
			if err != nil {
				t.Fatal(err)
			}
			for _, chunk := range [][]byte{tc.data[:split], tc.data[split:]} {
				if n, err := writer.Write(chunk); err != nil || n != len(chunk) {
					t.Fatal("guard did not consume its exact chunk")
				}
			}
			if err := writer.Close(); err != nil || !bytes.Equal(output.Bytes(), want) {
				t.Fatalf("chunk split changed masking: split=%d", split)
			}
			if writer.pending != nil || writer.matches != nil || writer.output != nil {
				t.Fatal("closed stream retained private tail buffers")
			}
			if writer.Close() != nil {
				t.Fatal("joined close was not idempotent")
			}
		}
	}
}

func TestSnapshotOwnsInputsAndWithholdsPrefixUntilStreamEnd(t *testing.T) {
	pattern := []byte("abcdef")
	snapshot, err := New([][]byte{pattern})
	if err != nil {
		t.Fatal(err)
	}
	clear(pattern)
	var output bytes.Buffer
	writer, err := NewWriter(snapshot, &output)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte("abcde") {
		if _, err := writer.Write([]byte{b}); err != nil || output.Len() != 0 {
			t.Fatal("a potential secret prefix escaped before an explicit stream end")
		}
	}
	if _, err := writer.Write([]byte("f")); err != nil || output.String() != Marker {
		t.Fatal("snapshot lost input ownership or reprocessed the marker")
	}
	if writer.Close() != nil {
		t.Fatal("complete guarded stream did not join")
	}
	if _, err := writer.Write([]byte("later")); err != ErrGuard {
		t.Fatal("closed stream accepted more output")
	}
}

func TestAllSmallStreamsAgreeWithIndependentReference(t *testing.T) {
	patterns := [][]byte{[]byte("a"), []byte("aba"), []byte("bab"), []byte("bb"), []byte("baab")}
	snapshot, err := New(patterns)
	if err != nil {
		t.Fatal(err)
	}
	for bits := 0; bits < 256; bits++ {
		data := make([]byte, 8)
		for i := range data {
			data[i] = byte('a' + (bits>>i)&1)
		}
		var output bytes.Buffer
		writer, err := NewWriter(snapshot, &output)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range data {
			if _, err := writer.Write([]byte{b}); err != nil {
				t.Fatal(err)
			}
		}
		if writer.Close() != nil || !bytes.Equal(output.Bytes(), reference(patterns, data)) {
			t.Fatal("failure links, overlapping suffixes or ring reuse changed masking")
		}
	}
}

func TestOverlappingLiteralsNeverEmitTheSecondTail(t *testing.T) {
	snapshot, err := New([][]byte{[]byte("abcd"), []byte("cdef"), []byte("gh")})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	writer, err := NewWriter(snapshot, &output)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte("<abcdefgh>") {
		if _, err := writer.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if writer.Close() != nil || output.String() != "<"+Marker+Marker+">" {
		t.Fatal("overlapping literals leaked a tail or merged adjacent matches")
	}
}

func TestMatchedReportsUnchangedReplacement(t *testing.T) {
	snapshot, err := New([][]byte{[]byte(Marker)})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{Marker, "clean"} {
		var output bytes.Buffer
		writer, err := NewWriter(snapshot, &output)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(input)); err != nil || writer.Close() != nil {
			t.Fatal("guarded write failed")
		}
		if output.String() != input || writer.Matched() != (input == Marker) {
			t.Fatal("match event was not reported independently of the bytes")
		}
	}
}
