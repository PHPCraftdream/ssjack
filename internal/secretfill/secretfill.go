// Package secretfill puts stored secret values in the place of their keys. A
// text names a secret as {{KEY}}; the model writes the key and never sees the
// value.
package secretfill

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"

	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

// Source returns the values that may be used now, by key. The caller owns them.
type Source func(context.Context) (map[string][]byte, error)

var placeholder = regexp.MustCompile(`\{\{([a-zA-Z0-9][a-zA-Z0-9._-]{0,63})\}\}`)

// Filler collects the values it has inserted.
type Filler struct {
	values map[string][]byte
	used   map[string]bool
}

func New(values map[string][]byte) *Filler {
	return &Filler{values: values, used: make(map[string]bool)}
}

// Text replaces known keys once; an inserted value is not searched again. An
// unknown {{word}} stays, because it may be a template of another program.
func (f *Filler) Text(text string) string {
	return placeholder.ReplaceAllStringFunc(text, func(match string) string {
		key := match[2 : len(match)-2]
		value, known := f.values[key]
		if !known {
			return match
		}
		f.used[key] = true
		return string(value)
	})
}

// JSON replaces keys in every string value of decoded JSON, not in names.
func (f *Filler) JSON(value any) any {
	switch v := value.(type) {
	case string:
		return f.Text(v)
	case []any:
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = f.JSON(item)
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(v))
		for name, item := range v {
			result[name] = f.JSON(item)
		}
		return result
	}
	return value
}

// Guard masks the inserted values, also if the database changes meanwhile.
func (f *Filler) Guard() (*outputguard.Snapshot, error) {
	patterns := make([][]byte, 0, len(f.used))
	for key := range f.used {
		patterns = append(patterns, f.values[key])
	}
	return outputguard.New(patterns)
}

// Used tells whether a value was inserted.
func (f *Filler) Used() bool { return len(f.used) != 0 }

// Mask hides the inserted values in decoded JSON: in strings, names and numbers.
func (f *Filler) Mask(value any) (any, error) {
	guard, err := f.Guard()
	if err != nil {
		return nil, err
	}
	return mask(guard, value)
}

func mask(guard *outputguard.Snapshot, value any) (any, error) {
	switch v := value.(type) {
	case string:
		var out bytes.Buffer
		writer, err := outputguard.NewWriter(guard, &out)
		if err != nil {
			return nil, err
		}
		if _, err := writer.Write([]byte(v)); err != nil {
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		return out.String(), nil
	case json.Number:
		text, err := mask(guard, v.String())
		if err != nil || text == v.String() {
			return v, err
		}
		return text, nil
	case []any:
		result := make([]any, len(v))
		for i, item := range v {
			masked, err := mask(guard, item)
			if err != nil {
				return nil, err
			}
			result[i] = masked
		}
		return result, nil
	case map[string]any:
		result := make(map[string]any, len(v))
		for name, item := range v {
			masked, err := mask(guard, item)
			if err != nil {
				return nil, err
			}
			safe, err := mask(guard, name)
			if err != nil {
				return nil, err
			}
			result[safe.(string)] = masked
		}
		return result, nil
	}
	return value, nil
}

// Close clears the values.
func (f *Filler) Close() {
	for key, value := range f.values {
		clear(value)
		delete(f.values, key)
	}
}
