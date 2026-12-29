package outputguard

import (
	"fmt"
	"io"
	"testing"
)

// benchValues are count values of size bytes that differ early, as keys do.
func benchValues(b *testing.B, count, size int) *Snapshot {
	b.Helper()
	values := make([][]byte, count)
	for i := range values {
		values[i] = make([]byte, size)
		for j := range values[i] {
			values[i][j] = byte('a' + (i*31+j*7)%26)
		}
		copy(values[i], fmt.Sprintf("%04d", i))
	}
	snapshot, err := New(values)
	if err != nil {
		b.Fatal(err)
	}
	return snapshot
}

func BenchmarkUnion(b *testing.B) {
	known, empty, one := benchValues(b, 60, 400), benchValues(b, 0, 0), benchValues(b, 1, 400)
	for name, pair := range map[string][2]*Snapshot{"same": {known, known}, "empty": {known, empty}, "contained": {known, one}} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Union(pair[0], pair[1]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWriter(b *testing.B) {
	known, data := benchValues(b, 60, 400), make([]byte, 32<<10)
	for i := range data {
		data[i] = byte('a' + i%26)
	}
	w, err := NewWriter(known, io.Discard)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if _, err := w.Write(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewWriter(b *testing.B) {
	known := benchValues(b, 60, 400)
	b.ReportAllocs()
	for b.Loop() {
		w, err := NewWriter(known, io.Discard)
		if err != nil || w.Close() != nil {
			b.Fatal(err)
		}
	}
}
