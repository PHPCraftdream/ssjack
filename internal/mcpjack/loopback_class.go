package mcpjack

import "errors"

// IsUncertain reports that the route failed after the peer may have acted.
func IsUncertain(err error) bool {
	return errors.Is(err, errLoopbackUncertain) || err == ErrUncertain
}
