package secretfill

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

func TestKeysBecomeValues(t *testing.T) {
	values := map[string][]byte{"DB_PASS": []byte("p{{TOKEN}}$&"), "TOKEN": []byte("t-1234"), "a.b-c": []byte("dots"), "unused": []byte("unused value")}
	f := New(values)
	for text, want := range map[string]string{
		"": "", "plain": "plain", "x={{DB_PASS}}": "x=p{{TOKEN}}$&", "{{TOKEN}}{{TOKEN}}": "t-1234t-1234", "{{a.b-c}}": "dots", "{{{TOKEN}}}": "{t-1234}",
		"{{ TOKEN }}": "{{ TOKEN }}", "{{token}}": "{{token}}", "{{.Names}} {{json .}} {{OTHER}}": "{{.Names}} {{json .}} {{OTHER}}", "TOKEN": "TOKEN",
	} {
		if got := f.Text(text); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	input := map[string]any{"{{TOKEN}}": "{{TOKEN}}", "list": []any{"{{a.b-c}}", 1, nil, true, map[string]any{"deep": "-{{TOKEN}}-"}}}
	want := map[string]any{"{{TOKEN}}": "t-1234", "list": []any{"dots", 1, nil, true, map[string]any{"deep": "-t-1234-"}}}
	if got := f.JSON(input); !reflect.DeepEqual(got, want) || input["{{TOKEN}}"] != "{{TOKEN}}" {
		t.Errorf("JSON: %v", got)
	}
	guard, err := f.Guard()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w, err := outputguard.NewWriter(guard, &out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("t-1234 unused value")); err != nil || w.Close() != nil || out.String() != outputguard.Marker+" unused value" {
		t.Errorf("mask: %q, %v", out.String(), err)
	}
	kept := values["TOKEN"]
	f.Close()
	if !bytes.Equal(kept, make([]byte, len(kept))) || len(values) != 0 {
		t.Error("values were not cleared")
	}
}
