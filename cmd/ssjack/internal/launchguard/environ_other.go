//go:build !linux

package launchguard

// HideStartupEnvironment has no implementation outside Linux.
func HideStartupEnvironment() error { return nil }
