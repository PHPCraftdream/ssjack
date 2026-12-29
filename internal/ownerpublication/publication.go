// Package ownerpublication persists prepared encrypted-file publications.
package ownerpublication

import (
	"errors"
	"os"

	"github.com/PHPCraftdream/ssjack/internal/transferlocal/osfs"
)

// Replace publishes an already flushed same-volume staging file, without fallback.
func Replace(source, destination string) error { return replace(source, destination) }

// Create publishes an already flushed same-volume staging file under a free name.
// An existing destination is never replaced and reports os.ErrExist.
func Create(source, destination string) error { return create(source, destination) }

// ErrCreateUnsupported means the filesystem has no atomic no-replace rename.
var ErrCreateUnsupported = osfs.ErrRenameNoReplaceUnsupported

func create(source, destination string) error {
	err := osfs.RenameNoReplace(source, destination)
	if errors.Is(err, osfs.ErrDestinationExists) {
		return &os.PathError{Op: "create", Path: destination, Err: os.ErrExist}
	}
	return err
}

// Sync never writes file contents; the caller verifies ciphertext before and after.
func Sync(path string) error {
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return errors.New("encrypted publication must be a regular file")
	}
	return syncPublication(path, before)
}
