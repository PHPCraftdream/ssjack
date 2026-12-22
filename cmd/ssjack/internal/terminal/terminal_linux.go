//go:build linux

package terminal

import "golang.org/x/sys/unix"

func PrepareTerminalOutput(_ int) (func() error, error) {
	return func() error { return nil }, nil
}

func muteEcho(fd int) (func() error, error) {
	previous, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	muted := *previous
	muted.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &muted); err != nil {
		return nil, err
	}
	return func() error { return unix.IoctlSetTermios(fd, unix.TCSETS, previous) }, nil
}
