package launchguard

import "golang.org/x/sys/unix"

// HideStartupEnvironment makes this process non-dumpable: unsetenv does not
// erase the initial block behind /proc/<pid>/environ. Exec resets it in children.
func HideStartupEnvironment() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
