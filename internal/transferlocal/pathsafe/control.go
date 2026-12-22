package pathsafe

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/PHPCraftdream/ssjack/internal/transfercore"
)

// ForbiddenSourcePath reports whether any component is a control entry that
// may not be uploaded.
func ForbiddenSourcePath(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if transfercore.ForbiddenSourceComponent(part) {
			return true
		}
	}
	return false
}

// VerifyNoAlias refuses a caller-supplied root-relative path that could name
// one of the control entries by another name: a Windows short name, or an
// existing component that is the same file as a control entry next to it.
func VerifyNoAlias(root, rel string, names []string) error {
	parts := strings.Split(rel, "/")
	if runtime.GOOS == "windows" {
		for _, part := range parts {
			if isShortName(part) {
				return Refused("path component looks like a Windows short name")
			}
		}
	}
	parent := root
	for _, part := range parts {
		current := filepath.Join(parent, part)
		alias, exists, err := isControlAlias(parent, current, names)
		if err != nil {
			return Refused("path cannot be inspected")
		}
		if alias {
			return Refused("path names a protected control entry")
		}
		if !exists {
			return nil
		}
		parent = current
	}
	return nil
}

// isControlAlias compares current with the control entries of parent by file
// identity; links under a control name are followed.
func isControlAlias(parent, current string, names []string) (alias, exists bool, err error) {
	info, err := os.Lstat(current)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	for _, name := range names {
		control, err := os.Stat(filepath.Join(parent, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, true, err
		}
		if os.SameFile(info, control) {
			return true, true, nil
		}
	}
	return false, true, nil
}

// isShortName reports the 8.3 alias form: a base of at most 8 characters
// ending in ~N and an extension of at most 3.
func isShortName(name string) bool {
	base, ext, _ := strings.Cut(name, ".")
	if utf8.RuneCountInString(base) > 8 || utf8.RuneCountInString(ext) > 3 || strings.ContainsAny(name, " +,;=[]") || strings.Contains(ext, ".") {
		return false
	}
	tilde := strings.LastIndexByte(base, '~')
	if tilde < 1 || tilde == len(base)-1 {
		return false
	}
	for _, r := range base[tilde+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
