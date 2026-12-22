//go:build windows

package pathsafe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/PHPCraftdream/ssjack/internal/transfercore"
	"github.com/PHPCraftdream/ssjack/internal/transferlocal/localtest"
)

func TestValidateLocalRelPathWindowsValid(t *testing.T) {
	valid := []string{
		"file.txt",
		"dir/file.txt",
		"данные файл.txt",
		"with space.txt",
		"..hidden",
		"a.b.c",
		"null.txt",
		"COM10",
	}
	for _, p := range valid {
		if err := ValidateLocalRelPath(p, transfercore.DefaultLimits()); err != nil {
			t.Errorf("ValidateLocalRelPath(%q) = %v, want nil", p, err)
		}
	}
}

func TestValidateLocalRelPathWindowsRefused(t *testing.T) {
	dir := "tempdir"
	refused := []string{
		"",
		"/abs",
		"a/../b",
		"a//b",
		`a\b`,
		"a:b",
		"a\x01b",
		"a\x7fb",
		"x.",
		"x ",
		"CON",
		"con",
		"Con.txt",
		"NUL.tar.gz",
		"PRN",
		"AUX",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
		"com3.txt",
	}
	for _, p := range refused {
		t.Run(p, func(t *testing.T) {
			err := ValidateLocalRelPath(p, transfercore.DefaultLimits())
			localtest.RequireClass(t, err, transfercore.ClassRefusedPath, dir)
		})
	}
	limits := transfercore.DefaultLimits()
	t.Run("too deep", func(t *testing.T) {
		deep := strings.Repeat("a/", limits.MaxDepth+1) + "x"
		localtest.RequireClass(t, ValidateLocalRelPath(deep, limits), transfercore.ClassRefusedPath, dir)
	})
	t.Run("too long", func(t *testing.T) {
		long := strings.Repeat("a", limits.MaxPathBytes+1)
		localtest.RequireClass(t, ValidateLocalRelPath(long, limits), transfercore.ClassRefusedPath, dir)
	})
}

func TestValidateLocalComponentWindows(t *testing.T) {
	if err := validateLocalComponent(""); err == nil {
		t.Fatal("validateLocalComponent(\"\") = nil, want error")
	}
	if err := validateLocalComponent(".."); err == nil {
		t.Fatal(`validateLocalComponent("..") = nil, want error`)
	}
}

func TestShortNameForm(t *testing.T) {
	for _, name := range []string{"GIT~1", "git~1", "SSH~1", "CLAUDE~1", "MCP~1.JSO", "ENVRC~1", "GI1A2B~1", "a~12"} {
		if !isShortName(name) {
			t.Errorf("isShortName(%q) = false", name)
		}
		localtest.RequireClass(t, VerifyNoAlias("C:\\nowhere", "dir/"+name, nil), transfercore.ClassRefusedPath)
	}
	for _, name := range []string{"file~", "~1", "~$doc.docx", "a~b", "report~2024", "a~1.json", "a~1.b.c", "my ~1", "PROGRA~1x"} {
		if isShortName(name) {
			t.Errorf("isShortName(%q) = true", name)
		}
	}
}

func TestShortNameIsControlAlias(t *testing.T) {
	dir := localtest.TempDir(t)
	long := filepath.Join(dir, ".claude")
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	wide, err := windows.UTF16PtrFromString(long)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(wide, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) >= len(buf) {
		t.Skipf("short path is unavailable: %v", err)
	}
	short := filepath.Base(windows.UTF16ToString(buf[:n]))
	if strings.EqualFold(short, ".claude") {
		t.Skip("volume does not generate 8.3 names")
	}
	alias, _, err := isControlAlias(dir, filepath.Join(dir, short), []string{".claude"})
	if err != nil || !alias {
		t.Fatalf("isControlAlias(%q) = %v, %v", short, alias, err)
	}
}

func TestReservedDeviceBaseFirstDot(t *testing.T) {
	if !reservedDeviceName("nul.txt.x") {
		t.Fatal("reservedDeviceName(\"nul.txt.x\") = false, want true (base is up to first dot)")
	}
	if reservedDeviceName("null.txt") {
		t.Fatal("reservedDeviceName(\"null.txt\") = true, want false")
	}
}
