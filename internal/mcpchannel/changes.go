package mcpchannel

import "time"

// ChangesTool is the one call of the control channel. It waits until the
// connections of the session differ from the generation the bridge has seen.
const ChangesTool = "changes"

// ChangesWait is how long one such call waits; it ends before OperationBudget.
const ChangesWait = 15 * time.Second

// ChangesInput names the generation the bridge has applied.
type ChangesInput struct {
	Seen uint64 `json:"seen"`
}

// Changes is the state of the connections: Active are the ordinals in use,
// Added the channels of those attached after the start. Renewed counts, by
// ordinal, how often a lost connection was opened again on the same channel; its
// tools are then read again.
type Changes struct {
	Generation uint64       `json:"generation"`
	Active     []int        `json:"active"`
	Added      []Descriptor `json:"added"`

	Renewed map[int]uint64 `json:"renewed,omitempty"`
}
