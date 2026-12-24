// Package sessionmemory is the remembered choice of the entries that a session
// may use. It holds only digests: an entry whose identity changed no longer
// matches and has to be chosen again. The record grants nothing.
package sessionmemory

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
)

var ErrInvalid = errors.New("invalid remembered session choice")

const (
	// MaxEntries is more than all accounts and secrets of a database.
	MaxEntries  = 512
	tokenLength = 16
	shortLength = 8 // enough to tell a known entry from a new one
)

// Record is stored in the encrypted database.
type Record struct {
	Chosen  []string `json:"chosen"`
	Skipped []string `json:"skipped"`
}

// Token identifies an entry by its kind and everything that must stay the same.
func Token(kind string, parts ...string) string {
	h := sha256.New()
	for _, part := range append([]string{kind}, parts...) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))[:tokenLength]
}

// Add records one entry of the current choice.
func (r *Record) Add(token string, chosen bool) {
	if chosen {
		r.Chosen = append(r.Chosen, token)
	} else {
		r.Skipped = append(r.Skipped, token[:shortLength])
	}
}

// Find tells whether the entry was chosen and whether it was offered at all.
func (r *Record) Find(token string) (chosen, known bool) {
	if r == nil {
		return false, false
	}
	chosen = slices.Contains(r.Chosen, token)
	return chosen, chosen || slices.Contains(r.Skipped, token[:shortLength])
}

func (r *Record) Clone() *Record {
	if r == nil {
		return nil
	}
	return &Record{Chosen: slices.Clone(r.Chosen), Skipped: slices.Clone(r.Skipped)}
}

// Equal ignores the order.
func (r *Record) Equal(other *Record) bool {
	if r == nil || other == nil {
		return r == other
	}
	same := func(a, b []string) bool {
		a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
		return slices.Equal(a, b)
	}
	return same(r.Chosen, other.Chosen) && same(r.Skipped, other.Skipped)
}

func (r *Record) Validate() error {
	if r == nil {
		return nil
	}
	if len(r.Chosen)+len(r.Skipped) > MaxEntries || !valid(r.Chosen, tokenLength) || !valid(r.Skipped, shortLength) {
		return ErrInvalid
	}
	return nil
}

func valid(tokens []string, length int) bool {
	for _, token := range tokens {
		raw, err := hex.DecodeString(token)
		if err != nil || len(token) != length || hex.EncodeToString(raw) != token {
			return false
		}
	}
	return true
}

// Fields is the form for the canonical encoder.
func (r *Record) Fields() map[string]any {
	list := func(tokens []string) []any {
		result := make([]any, len(tokens))
		for i, token := range tokens {
			result[i] = token
		}
		return result
	}
	return map[string]any{"chosen": list(r.Chosen), "skipped": list(r.Skipped)}
}

// ValidateFields checks a decoded record before it is loaded.
func ValidateFields(raw any) error {
	fields, ok := raw.(map[string]any)
	if !ok || len(fields) != 2 {
		return ErrInvalid
	}
	for _, name := range []string{"chosen", "skipped"} {
		list, ok := fields[name].([]any)
		if !ok || len(list) > MaxEntries {
			return ErrInvalid
		}
		for _, token := range list {
			if _, ok := token.(string); !ok {
				return ErrInvalid
			}
		}
	}
	return nil
}
