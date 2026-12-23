package terminal

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/PHPCraftdream/ssjack/internal/debugmode"
	"golang.org/x/term"
)

func Secret(prompt string) ([]byte, error) {
	return TerminalInput(prompt, false)
}

func TerminalInput(prompt string, allowEmpty bool) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		if debugmode.Scripted() {
			return scriptedInput(prompt, allowEmpty)
		}
		return nil, errors.New("an interactive terminal is required for this prompt; only existing vault unlock accepts --vault-password or SSJACK_VAULT_PASSWORD")
	}
	secret, err := secretFrom(int(os.Stdin.Fd()), prompt, os.Stderr)
	if err != nil {
		return nil, errors.New("failed to read secret")
	}
	if (!allowEmpty && len(secret) == 0) || len(secret) > 16*1024 {
		clear(secret)
		return nil, errors.New("secret must contain 1 to 16384 bytes")
	}
	return secret, nil
}

func secretFrom(fd int, prompt string, output io.Writer) ([]byte, error) {
	return readHidden(prompt, output,
		func() (func() error, error) { return muteEcho(fd) },
		func() ([]byte, error) { return term.ReadPassword(fd) })
}

// readHidden turns echo off before the prompt invites input, and restores the
// terminal on every return.
func readHidden(prompt string, output io.Writer, mute func() (func() error, error), read func() ([]byte, error)) (secret []byte, err error) {
	restore, err := mute()
	if err != nil {
		return nil, err
	}
	defer func() {
		if failed := restore(); failed != nil && err == nil {
			clear(secret)
			secret, err = nil, failed
		}
	}()
	fmt.Fprint(output, prompt)
	secret, err = read()
	fmt.Fprintln(output)
	if err != nil {
		clear(secret)
		return nil, err
	}
	return secret, nil
}

func ConfirmedSecret() ([]byte, error) {
	return ConfirmedSecretFor("container secret")
}

func ConfirmedSecretFor(label string) ([]byte, error) {
	if value, ok := debugmode.Password(); ok {
		return value, nil
	}
	secret, err := Secret("New " + label + ": ")
	if err != nil {
		return nil, err
	}
	confirmation, err := Secret("Confirm " + label + ": ")
	defer clear(confirmation)
	if err != nil {
		clear(secret)
		return nil, err
	}
	if subtle.ConstantTimeCompare(secret, confirmation) != 1 {
		clear(secret)
		return nil, errors.New("secrets do not match")
	}
	warnWeakSecret(os.Stderr, secret)
	return secret, nil
}

// warnWeakSecret never blocks, and its fixed text reveals nothing about the value.
func warnWeakSecret(output io.Writer, secret []byte) {
	distinct := make(map[rune]struct{})
	defer clear(distinct)
	count := 0
	for rest := secret; len(rest) > 0; count++ {
		r, size := utf8.DecodeRune(rest)
		distinct[r] = struct{}{}
		rest = rest[size:]
	}
	if count < 12 || len(distinct) < 5 {
		fmt.Fprintln(output, "Warning: this new secret looks easy to guess. Anyone holding the encrypted file can try guesses offline; a long random passphrase is safer. ssjack does not block it.")
	}
}
