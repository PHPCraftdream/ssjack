package teaenv

import (
	"os"
	"testing"
)

func TestScrubRemovesOnlyTheDebugSwitches(t *testing.T) {
	t.Setenv("TEA_TRACE", "synthetic-trace-path")
	t.Setenv("TEA_DEBUG", "true")
	t.Setenv("TEA_KEPT", "kept")
	if err := Scrub(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TEA_TRACE", "TEA_DEBUG"} {
		if _, present := os.LookupEnv(name); present {
			t.Fatalf("%s survived the scrub", name)
		}
	}
	if os.Getenv("TEA_KEPT") != "kept" {
		t.Fatal("unrelated variable was removed")
	}
}

func TestBlockedFoldsCaseOnlyWhereTheEnvironmentDoes(t *testing.T) {
	if !blocked("Tea_Trace", true) || blocked("Tea_Trace", false) || !blocked("TEA_DEBUG", false) || blocked("TEA_TRACED", true) {
		t.Fatal("unexpected switch matching")
	}
}
