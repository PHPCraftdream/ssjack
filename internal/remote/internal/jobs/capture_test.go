package remote

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
)

// BenchmarkCaptureFull writes to a capture that already holds its limit.
func BenchmarkCaptureFull(b *testing.B) {
	for _, size := range []int{100, 32 << 10} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var c capture
			_, _ = c.Write(make([]byte, outputLimit))
			data := make([]byte, size)
			b.SetBytes(int64(size))
			for b.Loop() {
				_, _ = c.Write(data)
			}
		})
	}
}

// TestCaptureKeepsTheLastBytes compares every read with the plain tail of what
// was written.
func TestCaptureKeepsTheLastBytes(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, largest := range []int{300, 40 << 10, outputLimit + 5000} {
		var c capture
		var all []byte
		for len(all) < 3*outputLimit {
			data := make([]byte, random.IntN(largest+1))
			for i := range data {
				data[i] = byte(random.Uint32())
			}
			if n, err := c.Write(data); n != len(data) || err != nil {
				t.Fatal(n, err)
			}
			all = append(all, data...)
			if len(c.data) > outputLimit {
				t.Fatalf("holds %d bytes", len(c.data))
			}
			kept := int64(max(0, len(all)-outputLimit))
			for _, offset := range []int64{0, kept, kept + random.Int64N(int64(len(all))-kept+1), int64(len(all))} {
				got, next, lost, err := c.read(offset)
				from := max(offset, kept)
				want := all[from:min(from+chunkLimit, int64(len(all)))]
				if err != nil || lost != (offset < kept) || next != from+int64(len(want)) || !bytes.Equal(got, want) {
					t.Fatalf("read at %d of %d: %d bytes to %d, lost %t, %v", offset, len(all), len(got), next, lost, err)
				}
			}
		}
	}
}
