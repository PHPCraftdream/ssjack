// Package teaenv removes the Bubble Tea debugging switches before any TUI starts.
package teaenv

import (
	"os"
	"runtime"
	"strings"
)

// TEA_TRACE logs raw terminal input to a file; TEA_DEBUG writes panic dumps.
func blocked(name string, foldCase bool) bool {
	for _, variable := range []string{"TEA_TRACE", "TEA_DEBUG"} {
		if name == variable || (foldCase && strings.EqualFold(name, variable)) {
			return true
		}
	}
	return false
}

// Scrub removes the switches from the process environment.
func Scrub() error {
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if blocked(name, runtime.GOOS == "windows") {
			if err := os.Unsetenv(name); err != nil {
				return err
			}
		}
	}
	return nil
}
