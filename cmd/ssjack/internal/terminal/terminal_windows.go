//go:build windows

package terminal

import "golang.org/x/sys/windows"

func PrepareTerminalOutput(fd int) (func() error, error) {
	handle := windows.Handle(fd)
	var previous uint32
	if err := windows.GetConsoleMode(handle, &previous); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(handle, previous|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return nil, err
	}
	return func() error { return windows.SetConsoleMode(handle, previous) }, nil
}

func muteEcho(fd int) (func() error, error) {
	handle := windows.Handle(fd)
	var previous uint32
	if err := windows.GetConsoleMode(handle, &previous); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(handle, previous&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() error { return windows.SetConsoleMode(handle, previous) }, nil
}
