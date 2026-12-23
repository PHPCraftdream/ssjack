// Package debugmode takes the database password from the command line for
// debugging without a person at the terminal. It is deliberately unsafe.
package debugmode

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Option puts the real database password in argv; see docs/DEBUG-MODE.md.
const Option = "--DANGER_ONLY_DEBUG_PASSWORD"

// Switch must be "true" in the environment for the option to work.
const Switch = "SSJACK_DEBUG"

const maximum = 16384

// Warning is printed on every use.
const Warning = `
!!! DANGER !!! DANGER !!! DANGER !!!
FOR DEBUGGING ONLY. Your database password is on the command line.
Every program on this computer can read it, including the AI assistant started
through ssjack, and it stays in shell history, logs and chat transcripts.
Whoever reads it can open every key and password in the database.
Never use this for normal work. Afterwards change the password: ssjack vault passwd
!!! DANGER !!! DANGER !!! DANGER !!!

`

var errUsage = errors.New("use " + Option + "=VALUE once, as the first argument, at most 16384 bytes; nothing was started")

var errDisabled = errors.New(Option + " works only with " + Switch + "=true in the environment; nothing was started")

var password []byte

// Consume takes the leading option and refuses it anywhere else, so it never
// reaches a child command.
func Consume(args []string) ([]string, error) { return consume(args, os.Stderr) }

func consume(args []string, warnings io.Writer) ([]string, error) {
	clear(password)
	password = nil
	enabled := os.Getenv(Switch) == "true"
	// Children must not inherit the switch.
	if err := os.Unsetenv(Switch); err != nil {
		return nil, errors.New("cannot remove " + Switch + " from the environment")
	}
	var value string
	supplied := false
	if len(args) > 0 {
		if name, rest, found := strings.Cut(args[0], "="); found && name == Option {
			value, supplied, args = rest, true, args[1:]
		}
	}
	if slices.ContainsFunc(args, isOption) || supplied && (value == "" || len(value) > maximum) {
		return nil, errUsage
	}
	if supplied {
		if !enabled {
			return nil, errDisabled
		}
		if _, err := fmt.Fprint(warnings, Warning); err != nil {
			return nil, errors.New("the debug password warning could not be displayed")
		}
		password = []byte(value)
	}
	return args, nil
}

// isOption matches both dash spellings, with or without a value.
func isOption(argument string) bool {
	name, _, _ := strings.Cut(argument, "=")
	return name == Option || name == Option[1:]
}

// Password returns a copy the caller may wipe.
func Password() ([]byte, bool) {
	if password == nil {
		return nil, false
	}
	return bytes.Clone(password), true
}

// Scripted reports whether prompts may be answered from standard input.
func Scripted() bool { return password != nil }
