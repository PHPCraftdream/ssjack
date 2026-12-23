//go:build linux && amd64

package declarativeauthority

import (
	"context"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type TargetLease struct {
	mu     sync.Mutex
	fd     int
	file   *os.File
	closed bool
}

func AcquireTarget(ctx context.Context) (*TargetLease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.After(time.Now()) || time.Until(deadline) > time.Minute {
		return nil, ErrAuthority
	}
	parent, err := openStateParent(false)
	if err != nil {
		return nil, ErrAuthority
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, "synthetic", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrAuthority
	}
	f := os.NewFile(uintptr(fd), "synthetic")
	if f == nil {
		unix.Close(fd)
		return nil, ErrAuthority
	}
	okay := false
	defer func() {
		if !okay {
			_ = f.Close()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Uid == 0 || st.Mode&0777 != 0700 || st.Nlink == 0 {
		return nil, ErrAuthority
	}
	for {
		if ctx.Err() != nil {
			return nil, ErrAuthority
		}
		e := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			okay = true
			return &TargetLease{fd: fd, file: f}, nil
		}
		if e != unix.EWOULDBLOCK && e != unix.EAGAIN && e != unix.EINTR {
			return nil, ErrAuthority
		}
		t := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ErrAuthority
		case <-t.C:
		}
	}
}

func (l *TargetLease) Close() error {
	if l == nil {
		return ErrAuthority
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	fd := l.fd
	file := l.file
	l.fd = -1
	l.file = nil
	if fd < 0 || file == nil {
		return ErrAuthority
	}
	e := unix.Flock(fd, unix.LOCK_UN)
	ce := file.Close()
	if e != nil || ce != nil {
		return ErrAuthority
	}
	return nil
}
