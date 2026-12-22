package store

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// copySuffix matches what follows "<database>." in every name RecoveryPath produced,
// including the earlier "new-key-<profile>" form.
var copySuffix = regexp.MustCompile(`^(approval-snapshot|jack-binding-snapshot|snapshot|before-restore|before-upgrade|rotation-[0-9a-f]{32}|new-key(?:-[A-Za-z0-9][A-Za-z0-9._-]{0,63})?)-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\.ssjack\.ktav$`)

// Copy is one automatic copy of a database, found by name; contents are not read.
type Copy struct {
	Path, Label string
	info        os.FileInfo
}

// ListCopies returns the regular files beside path that carry its copy names.
func ListCopies(path string) ([]Copy, error) {
	dir, prefix := filepath.Dir(path), filepath.Base(path)+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var copies []Copy
	for _, entry := range entries {
		suffix, ours := strings.CutPrefix(entry.Name(), prefix)
		match := copySuffix.FindStringSubmatch(suffix)
		if !ours || match == nil {
			continue
		}
		name := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		// SameFile loads the Windows file identity now rather than at removal time.
		if !info.Mode().IsRegular() || !os.SameFile(info, info) {
			continue
		}
		copies = append(copies, Copy{Path: name, Label: match[1], info: info})
	}
	return copies, nil
}

// RemoveCopy deletes a listed copy only while it is still the same regular file.
func RemoveCopy(c Copy) error {
	current, err := os.Lstat(c.Path)
	if err != nil {
		return err
	}
	if c.info == nil || !current.Mode().IsRegular() || !os.SameFile(c.info, current) || current.Size() != c.info.Size() || !current.ModTime().Equal(c.info.ModTime()) {
		return errors.New("copy changed after it was listed; not removed")
	}
	return os.Remove(c.Path)
}
