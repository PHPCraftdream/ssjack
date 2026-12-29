// Package source reads local files and trees for sending: manifest walk,
// no-follow open and deterministic tar output under the local safety rules.
package source

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/PHPCraftdream/ssjack/internal/transfercore"
	"github.com/PHPCraftdream/ssjack/internal/transferlocal/hashcount"
	"github.com/PHPCraftdream/ssjack/internal/transferlocal/osfs"
	"github.com/PHPCraftdream/ssjack/internal/transferlocal/pathsafe"
)

// walkState carries the walk budget so a tree can be refused while walking,
// not only after the manifest is complete.
type walkState struct {
	ctx    context.Context
	limits transfercore.Limits
	total  int64
	count  int
}

func (s *walkState) cancelled() error {
	if s.ctx.Err() != nil {
		return transfercore.Fail(transfercore.ClassCancelled, "transfer was cancelled")
	}
	return nil
}

// cancelReader makes the walk stop between two blocks of a file.
type cancelReader struct {
	io.Reader
	state *walkState
}

func (r cancelReader) Read(p []byte) (int, error) {
	if err := r.state.cancelled(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

const msgControlTree = "source tree contains a protected control entry (.git, .ssh, .claude or .mcp.json)"

// refuseControl refuses a source path inside a protected control directory.
func refuseControl(root, rel string) error {
	if rel == "" {
		return nil
	}
	if pathsafe.ForbiddenSourcePath(rel) {
		return pathsafe.Refused("source is a protected control entry or inside one (.git, .ssh, .claude or .mcp.json)")
	}
	return pathsafe.VerifyNoAlias(root, rel, transfercore.ForbiddenSourceNames())
}

// Walk walks the tree at rel under the root and returns the manifest of
// regular files and directories only. rel "" means the root itself; a regular
// file rel yields a single-file manifest. Tree manifests list dirs and files
// relative to the walked rel directory; walking a single regular file yields
// a one-entry manifest whose Path is rel itself.
func Walk(ctx context.Context, root, rel string, limits transfercore.Limits) (transfercore.Manifest, error) {
	if err := limits.Validate(); err != nil {
		return transfercore.Manifest{}, transfercore.Fail(transfercore.ClassInternal, "transfer limits are invalid")
	}
	abs, info, err := pathsafe.ResolveStructural(root, rel, limits)
	if err != nil {
		return transfercore.Manifest{}, err
	}
	if err := refuseControl(root, rel); err != nil {
		return transfercore.Manifest{}, err
	}
	state := &walkState{ctx: ctx, limits: limits}
	var m transfercore.Manifest
	if info.Regular && rel != "" {
		if info.MultiLinked {
			return transfercore.Manifest{}, transfercore.Fail(transfercore.ClassRefusedPath, "source file has more than one hard link")
		}
		n, digest, err := hashOneFile(root, rel, state)
		if err != nil {
			return transfercore.Manifest{}, err
		}
		m.Files = append(m.Files, transfercore.Entry{Path: rel, Size: n, SHA256: digest})
		m.Normalize()
		return m, nil
	}
	if !info.Dir {
		return transfercore.Manifest{}, transfercore.Fail(transfercore.ClassRefusedPath, "source entry type is not supported")
	}
	if err := walk(root, abs, rel, "", &m, state); err != nil {
		return transfercore.Manifest{}, err
	}
	m.Normalize()
	return m, nil
}

// walk recurses one directory, refusing anything that is not a plain file or
// directory and re-checking limits on every entry.
func walk(root, absDir, dirRel, relPrefix string, m *transfercore.Manifest, state *walkState) error {
	if err := state.cancelled(); err != nil {
		return err
	}
	entries, err := readDirBeneath(root, dirRel)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := state.cancelled(); err != nil {
			return err
		}
		childRel := pathsafe.JoinRel(relPrefix, entry.Name())
		if err := pathsafe.ValidateLocalRelPath(childRel, state.limits); err != nil {
			return err
		}
		if transfercore.ForbiddenSourceComponent(entry.Name()) {
			return pathsafe.Refused(msgControlTree)
		}
		childDirRel := pathsafe.JoinRel(dirRel, entry.Name())
		absPath := filepath.Join(absDir, entry.Name())
		info, err := osfs.StatPath(absPath)
		if err != nil {
			return transfercore.Fail(transfercore.ClassIntegrity, "source changed during the walk")
		}
		if !info.Exist {
			return transfercore.Fail(transfercore.ClassIntegrity, "source changed during the walk")
		}
		if info.Reparse {
			return transfercore.Fail(transfercore.ClassRefusedPath, "source contains a symlink or reparse point")
		}
		switch {
		case info.Dir:
			state.count++
			if err := checkEntryLimit(state); err != nil {
				return err
			}
			m.Dirs = append(m.Dirs, childRel)
			if err := walk(root, absPath, childDirRel, childRel, m, state); err != nil {
				return err
			}
		case info.Regular:
			state.count++
			if err := checkEntryLimit(state); err != nil {
				return err
			}
			if info.MultiLinked {
				return transfercore.Fail(transfercore.ClassRefusedPath, "source file has more than one hard link")
			}
			n, digest, err := hashOneFile(root, childDirRel, state)
			if err != nil {
				return err
			}
			m.Files = append(m.Files, transfercore.Entry{Path: childRel, Size: n, SHA256: digest})
		default:
			return transfercore.Fail(transfercore.ClassRefusedPath, "source entry type is not supported")
		}
	}
	return nil
}

// checkEntryLimit enforces the entry-count budget as entries are discovered.
func checkEntryLimit(state *walkState) error {
	if state.count > state.limits.MaxEntries {
		return transfercore.Fail(transfercore.ClassLimit, "transfer exceeds the configured limits")
	}
	return nil
}

// hashOneFile hashes one source file, refusing a size change between open and
// read and enforcing the byte budget before reading it.
func hashOneFile(root, rel string, state *walkState) (int64, [32]byte, error) {
	file, info, err := openBeneath(root, rel)
	if err != nil {
		return 0, [32]byte{}, err
	}
	defer func() { _ = file.Close() }()
	if state.total+info.Size() > state.limits.MaxBytes {
		return 0, [32]byte{}, transfercore.Fail(transfercore.ClassLimit, "transfer exceeds the configured limits")
	}
	c := hashcount.New(nil)
	if _, err := io.Copy(c, cancelReader{file, state}); err != nil {
		if cancelled := state.cancelled(); cancelled != nil {
			return 0, [32]byte{}, cancelled
		}
		return 0, [32]byte{}, transfercore.Fail(transfercore.ClassInternal, "source could not be read")
	}
	n := c.Count()
	if n != info.Size() {
		return 0, [32]byte{}, transfercore.Fail(transfercore.ClassIntegrity, "source changed during the walk")
	}
	state.total += n
	return n, c.Sum(), nil
}

// OpenFile no-follow opens rel as a regular file for single-file
// transfers. DefaultLimits is the maximum bound; the engine applies tighter
// configured limits earlier.
func OpenFile(root, rel string) (*os.File, int64, error) {
	limits := transfercore.DefaultLimits()
	_, info, err := pathsafe.ResolveStructural(root, rel, limits)
	if err != nil {
		return nil, 0, err
	}
	if err := refuseControl(root, rel); err != nil {
		return nil, 0, err
	}
	if !info.Regular {
		return nil, 0, transfercore.Fail(transfercore.ClassRefusedPath, "source is not a regular file")
	}
	if info.MultiLinked {
		return nil, 0, transfercore.Fail(transfercore.ClassRefusedPath, "source file has more than one hard link")
	}
	file, opened, err := openBeneath(root, rel)
	if err != nil {
		return nil, 0, err
	}
	return file, opened.Size(), nil
}

// BeforeOpen is a test seam run between the path checks and the open.
var BeforeOpen = func() {}

func changed() error {
	return transfercore.Fail(transfercore.ClassRefusedPath, "source file cannot be opened")
}

// openDirBeneath opens the directory rel under root through held handles.
// os.Root follows links that stay inside it, so every opened directory must be
// the object inspected without following.
func openDirBeneath(root, rel string) (*os.Root, error) {
	before, err := os.Lstat(root)
	if err != nil || !before.IsDir() {
		return nil, changed()
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, changed()
	}
	if !sameDir(dir, before) {
		_ = dir.Close()
		return nil, changed()
	}
	if rel == "" {
		return dir, nil
	}
	for _, part := range strings.Split(rel, "/") {
		before, err := dir.Lstat(part)
		if err != nil || !before.IsDir() {
			_ = dir.Close()
			return nil, changed()
		}
		next, err := dir.OpenRoot(part)
		_ = dir.Close()
		if err != nil {
			return nil, changed()
		}
		if !sameDir(next, before) {
			_ = next.Close()
			return nil, changed()
		}
		dir = next
	}
	return dir, nil
}

func sameDir(dir *os.Root, want os.FileInfo) bool {
	got, err := dir.Stat(".")
	return err == nil && os.SameFile(want, got)
}

// openBeneath opens the single-link regular file rel under root without
// following a link at any component.
func openBeneath(root, rel string) (*os.File, os.FileInfo, error) {
	BeforeOpen()
	parent, base := pathsafe.SplitRelName(rel)
	dir, err := openDirBeneath(root, parent)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = dir.Close() }()
	before, err := dir.Lstat(base)
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, changed()
	}
	// O_NONBLOCK: a FIFO swapped in must not block the open.
	file, err := dir.OpenFile(base, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, changed()
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = file.Close()
		return nil, nil, changed()
	}
	links, err := osfs.LinkCount(file)
	if err != nil {
		_ = file.Close()
		return nil, nil, changed()
	}
	if links > 1 {
		_ = file.Close()
		return nil, nil, transfercore.Fail(transfercore.ClassRefusedPath, "source file has more than one hard link")
	}
	return file, info, nil
}

// readDirBeneath lists the directory rel under root through its own handle.
func readDirBeneath(root, rel string) ([]fs.DirEntry, error) {
	dir, err := openDirBeneath(root, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, transfercore.Fail(transfercore.ClassInternal, "source directory cannot be read")
	}
	return entries, nil
}
