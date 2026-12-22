package terminal

import (
	"bytes"
	"strings"
	"testing"
)

func TestWeakNewSecretWarningIsFixedText(t *testing.T) {
	warning := func(secret string) string {
		var output bytes.Buffer
		warnWeakSecret(&output, []byte(secret))
		return output.String()
	}
	first := warning("x")
	for _, secret := range []string{"short-1", strings.Repeat("ab", 20), "абвгдежз"} {
		if got := warning(secret); got == "" || got != first {
			t.Fatalf("weak secret warning differs or is missing: %q", got)
		}
	}
	if got := warning("synthetic long passphrase"); got != "" {
		t.Fatalf("strong secret warned: %q", got)
	}
}
