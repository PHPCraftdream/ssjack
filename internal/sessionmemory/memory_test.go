package sessionmemory

import (
	"slices"
	"strings"
	"testing"
)

func TestAChangedEntryIsNotRecognized(t *testing.T) {
	r := &Record{}
	r.Add(Token("ssh", "id", "box:22", "deploy"), true)
	r.Add(Token("secret", "a"), false)
	for _, test := range []struct {
		token         string
		chosen, known bool
	}{
		{Token("ssh", "id", "box:22", "deploy"), true, true},
		{Token("secret", "a"), false, true},
		{Token("ssh", "id", "other:22", "deploy"), false, false},
		{Token("ssh", "id", "box:22deploy", ""), false, false},
		{Token("secret", "id", "box:22", "deploy"), false, false},
	} {
		if chosen, known := r.Find(test.token); chosen != test.chosen || known != test.known {
			t.Errorf("%s: %v %v", test.token, chosen, known)
		}
	}
	if chosen, known := (*Record)(nil).Find(Token("ssh", "id")); chosen || known {
		t.Error("nothing was remembered, but something was found")
	}
	if err := r.Validate(); err != nil || ValidateFields(r.Fields()) != nil {
		t.Errorf("own record refused: %v", err)
	}
	copied := r.Clone()
	slices.Reverse(copied.Chosen)
	if !copied.Equal(r) || (&Record{}).Equal(r) || r.Equal(nil) {
		t.Error("comparison")
	}
}

func TestInvalidRecordsAreRefused(t *testing.T) {
	good, short := strings.Repeat("a", 16), strings.Repeat("b", 8)
	for name, r := range map[string]*Record{
		"short chosen": {Chosen: []string{short}}, "long skipped": {Skipped: []string{good}},
		"upper case": {Chosen: []string{strings.ToUpper(good)}}, "not hex": {Chosen: []string{strings.Repeat("z", 16)}},
		"too many": {Chosen: slices.Repeat([]string{good}, MaxEntries+1)},
	} {
		if r.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, raw := range map[string]any{
		"type": "x", "missing": map[string]any{"chosen": []any{}}, "extra": map[string]any{"chosen": []any{}, "skipped": []any{}, "x": 1},
		"item": map[string]any{"chosen": []any{1}, "skipped": []any{}},
	} {
		if ValidateFields(raw) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
