//go:build linux

package terminal

import (
	"bytes"
	"io"
	"os"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func pseudoTerminal(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func echoes(t *testing.T, terminal *os.File) bool {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return state.Lflag&unix.ECHO != 0
}

func TestSecretTypedTheMomentThePromptAppearsIsNotEchoed(t *testing.T) {
	master, slave := pseudoTerminal(t)
	if !echoes(t, slave) {
		t.Fatal("new pseudo-terminal does not echo")
	}
	const value, sentinel = "synthetic-typed-value", "synthetic-end"
	secret, err := secretFrom(int(slave.Fd()), "Secret: ", recorder(func(text string) {
		if text != "Secret: " {
			return
		}
		if echoes(t, slave) {
			t.Error("prompt printed while the terminal still echoes")
		}
		if _, err := master.WriteString(value + "\n"); err != nil {
			t.Error(err)
		}
	}))
	if err != nil || string(secret) != value {
		t.Fatal("secret was not read from the terminal")
	}
	if !echoes(t, slave) {
		t.Fatal("echo was not restored")
	}
	// Any echo is queued ahead of the sentinel.
	if _, err := slave.WriteString(sentinel); err != nil {
		t.Fatal(err)
	}
	var shown []byte
	chunk := make([]byte, 256)
	for !bytes.Contains(shown, []byte(sentinel)) {
		n, err := master.Read(chunk)
		if err != nil && err != io.EOF || n == 0 {
			t.Fatal("terminal output ended early")
		}
		shown = append(shown, chunk[:n]...)
	}
	if bytes.Contains(shown, []byte(value)) {
		t.Fatal("secret was echoed")
	}
}
