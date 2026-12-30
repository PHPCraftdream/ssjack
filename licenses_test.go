package ssjack

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLicenseTextIncludesProjectAndPinnedDependencyNotices(t *testing.T) {
	text := LicenseText()
	for _, required := range []string{
		"MIT OR Apache-2.0", "Copyright (c) 2026 ssjack contributors",
		"Apache License", "Version 2.0, January 2004", "MIT License",
		"The Ktav contributors", "licensing transition from the MIT License to the Apache License", "JSON Schema Go Project Authors",
		"Kohei YOSHIDA", "The Go Authors", "v0.8.1", "v1.8.0", "v0.4.3", "v3.0.2",
		"v0.56.0", "v0.47.0", "v0.45.0", "go1.26.12", "Additional IP Rights Grant (Patents)",
		"UNICODE LICENSE V3", "Nicholas Marriott",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("missing distribution notice %q", required)
		}
	}
}

func normalizeLicense(data []byte) string {
	return strings.TrimSpace(string(bytes.ReplaceAll(data, []byte{13, 10}, []byte{10})))
}

func TestNoticesMatchLinkedModuleLicenses(t *testing.T) {
	output, err := exec.Command("go", "list", "-mod=readonly", "-deps", "-json", "./cmd/ssjack").Output()
	if err != nil {
		t.Fatalf("inspect linked module inventory: %v", err)
	}
	type module struct {
		Path, Version, Dir string
		Main               bool
	}
	policyBytes, err := os.ReadFile("license-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Modules map[string]struct {
			Version     string `json:"version"`
			LicenseFile string `json:"license_file"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(policyBytes, &policy); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	seen := make(map[string]bool)
	for {
		var item struct{ Module *module }
		err := decoder.Decode(&item)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		m := item.Module
		if m == nil || m.Main || seen[m.Path] {
			continue
		}
		seen[m.Path] = true
		if !strings.Contains(thirdPartyNotices, m.Path+" "+m.Version) {
			t.Fatalf("unlisted linked module: %s %s", m.Path, m.Version)
		}
		entry, exists := policy.Modules[m.Path]
		if !exists || entry.Version != m.Version || entry.LicenseFile == "" || filepath.Base(entry.LicenseFile) != entry.LicenseFile {
			t.Fatalf("missing exact license-file policy: %s", m.Path)
		}
		content, err := os.ReadFile(filepath.Join(m.Dir, entry.LicenseFile))
		if err != nil {
			t.Fatalf("read pinned module license %s: %v", m.Path, err)
		}
		if !strings.Contains(thirdPartyNotices, normalizeLicense(content)) {
			t.Fatalf("license text differs from linked module: %s", m.Path)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no runtime dependency licenses were inspected")
	}
	content, err := os.ReadFile(filepath.Join(runtime.GOROOT(), "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(thirdPartyNotices, normalizeLicense(content)) != 1 {
		t.Fatal("actual Go runtime license must appear exactly once")
	}
}
