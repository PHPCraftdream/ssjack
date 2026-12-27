package stdindrain

import (
	"errors"
	"io"
	"syscall"
	"time"
)

const (
	IdleWindow  = 40 * time.Millisecond
	MaxBytes    = 64 * 1024
	MaxDuration = 2 * time.Second
)

var ErrDrain = errors.New("stdin tail could not be drained")

type PollFunc func(time.Duration) (bool, error)
type ReadFunc func([]byte) (int, error)

// Drain consumes available input synchronously until an idle window passes or
// the overall deadline is reached. Errors or limit exhaustion stop the caller
// from resuming, but do not guarantee that queued input was discarded.
func Drain(idle time.Duration, max int, poll PollFunc, read ReadFunc) error {
	if idle <= 0 || max <= 0 || poll == nil || read == nil {
		return ErrDrain
	}
	buf := make([]byte, 256)
	defer clear(buf)
	deadline := time.Now().Add(MaxDuration)
	consumed := 0
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return ErrDrain
		}
		wait := min(idle, remaining)
		ready, err := poll(wait)
		// A signal, such as the runtime's preemption, stops the system call.
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return ErrDrain
		}
		if !ready {
			if time.Until(deadline) <= 0 {
				return ErrDrain
			}
			return nil
		}
		if time.Until(deadline) <= 0 {
			return ErrDrain
		}
		n, err := read(buf[:min(len(buf), max-consumed)])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || n <= 0 || n > max-consumed {
			return ErrDrain
		}
		consumed += n
		if consumed == max {
			remaining = time.Until(deadline)
			if remaining <= 0 {
				return ErrDrain
			}
			ready, err = poll(min(idle, remaining))
			for errors.Is(err, syscall.EINTR) && time.Until(deadline) > 0 {
				ready, err = poll(min(idle, remaining))
			}
			if err != nil || ready || time.Until(deadline) <= 0 {
				return ErrDrain
			}
			return nil
		}
	}
}

// AwaitEnter discards raw input up to and including Enter or Ctrl+C, then runs
// drain for the tail of a multi-line paste.
func AwaitEnter(input io.Reader, drain func() error) error {
	if input == nil || drain == nil {
		return ErrDrain
	}
	var one [1]byte
	defer clear(one[:])
	for {
		if _, err := io.ReadFull(input, one[:]); err != nil {
			return ErrDrain
		}
		if one[0] == '\r' || one[0] == '\n' || one[0] == 0x03 {
			return drain()
		}
	}
}
