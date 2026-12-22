package appstoretext

import (
	"bytes"
	"context"
	"io"
	"math"
)

const streamChunk = 32 << 10

type StreamLimits struct {
	Input  int64
	Output int64
}

// ReplaceStream writes tentative bytes only. The caller must not publish the
// sink before success; late ambiguity or I/O failure can leave partial output.
// Reader/writer cancellation is the caller's responsibility. Mappings are
// borrowed for this synchronous call. Memory is bounded by mapping sizes.
func ReplaceStream(ctx context.Context, input io.Reader, output io.Writer, mappings []Mapping, reverse bool, limits StreamLimits) error {
	return replaceStream(ctx, input, output, mappings, reverse, nil, limits)
}

// ReverseCopyStream is the fail-closed reverse replacement for text leaving the
// trusted process. optional is nil or parallel to mappings. Every other mapping
// must match at least once, and at least one match is needed even if all are
// optional. No output is written before that; values overlapping past the end of
// a match are refused.
func ReverseCopyStream(ctx context.Context, input io.Reader, output io.Writer, mappings []Mapping, optional []bool, limits StreamLimits) error {
	if optional != nil && len(optional) != len(mappings) {
		return ErrInvalid
	}
	required := make([]bool, len(mappings))
	for i := range required {
		required[i] = optional == nil || !optional[i]
	}
	return replaceStream(ctx, input, output, mappings, true, required, limits)
}

// required is nil for the lenient engine; entries are cleared on first match.
func replaceStream(ctx context.Context, input io.Reader, output io.Writer, mappings []Mapping, reverse bool, required []bool, limits StreamLimits) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if input == nil || output == nil || limits.Input < 1 || limits.Input == math.MaxInt64 || limits.Output < 1 {
		return ErrInvalid
	}
	placeholders, tokens, err := prepareMappings(mappings, reverse)
	if err != nil {
		return err
	}
	lookahead, aggregate := 1, 0
	for i, token := range tokens {
		aggregate += len(mappings[i].Value)
		if aggregate > MaxText {
			return ErrInvalid
		}
		lookahead = max(lookahead, len(token), len(placeholders[i]))
	}
	window := lookahead
	if required != nil {
		window = 2 * lookahead
	}
	guard := newStreamGuard(placeholders)
	defer clear(guard.tail[:cap(guard.tail)])
	buffer := make([]byte, window+streamChunk)
	defer clear(buffer)
	writer := streamWriter{ctx: ctx, output: output, buffer: make([]byte, 0, streamChunk), limit: limits.Output}
	defer clear(writer.buffer[:cap(writer.buffer)])
	defer writer.discard()
	for _, needed := range required {
		if needed {
			writer.waiting++
		}
	}
	// All optional still needs one replacement.
	anyOf := required != nil && writer.waiting == 0
	if anyOf {
		writer.waiting = 1
	}
	used, idle := 0, 0
	var read int64
	eof := false
	for {
		for !eof && used < len(buffer) {
			if err := ctx.Err(); err != nil {
				return err
			}
			available := min(int64(len(buffer)-used), limits.Input-read+1)
			n, readErr := input.Read(buffer[used : used+int(available)])
			if n < 0 || n > int(available) {
				return ErrInvalid
			}
			if reverse {
				if err := guard.accept(buffer[used : used+n]); err != nil {
					return err
				}
			}
			used, read = used+n, read+int64(n)
			if read > limits.Input {
				return ErrInvalid
			}
			if readErr != nil && readErr != io.EOF {
				return readErr
			}
			eof = readErr == io.EOF
			if n == 0 && !eof {
				idle++
				if idle == 100 {
					return io.ErrNoProgress
				}
			} else {
				idle = 0
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if used == 0 && eof {
			if writer.waiting != 0 {
				return ErrInvalid
			}
			return writer.flush()
		}
		stop := used
		if !eof {
			stop = used - window + 1
		}
		at := 0
		for at < stop {
			if err := ctx.Err(); err != nil {
				return err
			}
			best := -1
			for i, token := range tokens {
				if bytes.HasPrefix(buffer[at:used], token) && (best < 0 || len(token) > len(tokens[best])) {
					best = i
				}
			}
			if best < 0 {
				if err := writer.put(buffer[at : at+1]); err != nil {
					return err
				}
				at++
				continue
			}
			if required != nil && straddles(buffer[at:used], len(tokens[best]), tokens) {
				return ErrInvalid
			}
			replacement := mappings[best].Value
			if reverse {
				replacement = placeholders[best]
			}
			if err := writer.put(replacement); err != nil {
				return err
			}
			at += len(tokens[best])
			if required != nil && required[best] {
				required[best] = false
				writer.waiting--
			}
			if anyOf {
				anyOf = false
				writer.waiting--
			}
		}
		copy(buffer, buffer[at:used])
		clear(buffer[used-at : used])
		used -= at
	}
}

// straddles reports a token starting inside rest[:n] and ending after it.
func straddles(rest []byte, n int, tokens [][]byte) bool {
	for at := 1; at < n; at++ {
		for _, token := range tokens {
			if len(token) > n-at && bytes.HasPrefix(rest[at:], token) {
				return true
			}
		}
	}
	return false
}

type streamWriter struct {
	ctx    context.Context
	output io.Writer
	buffer []byte
	limit  int64
	total  int64
	// Output is held in memory while required mappings are still unmatched.
	waiting int
	held    [][]byte
}

func (w *streamWriter) put(data []byte) error {
	if int64(len(data)) > w.limit-w.total {
		return ErrInvalid
	}
	w.total += int64(len(data))
	for len(data) != 0 {
		n := min(len(data), cap(w.buffer)-len(w.buffer))
		w.buffer = append(w.buffer, data[:n]...)
		data = data[n:]
		if len(w.buffer) == cap(w.buffer) {
			if err := w.flush(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *streamWriter) flush() error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if w.waiting != 0 {
		if len(w.buffer) != 0 {
			w.held = append(w.held, bytes.Clone(w.buffer))
			clear(w.buffer)
			w.buffer = w.buffer[:0]
		}
		return nil
	}
	for len(w.held) != 0 {
		if err := w.write(w.held[0]); err != nil {
			return err
		}
		clear(w.held[0])
		w.held[0] = nil
		w.held = w.held[1:]
	}
	if len(w.buffer) == 0 {
		return nil
	}
	err := w.write(w.buffer)
	clear(w.buffer)
	w.buffer = w.buffer[:0]
	return err
}

func (w *streamWriter) write(data []byte) error {
	n, err := w.output.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.ctx.Err()
	}
	return err
}

func (w *streamWriter) discard() {
	for _, chunk := range w.held {
		clear(chunk)
	}
	w.held = nil
}
