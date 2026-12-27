package ownerpacket

import "testing"

func TestSessionCommandShape(t *testing.T) {
	revision := uint64(1)
	account := "0123456789abcdef0123456789abcdef"
	command := func(change *SessionChange, revision *uint64) Command {
		return Command{Operation: "session", Revision: revision, Session: change}
	}
	for name, valid := range map[string]Command{
		"list":   command(&SessionChange{Action: "list"}, &revision),
		"attach": command(&SessionChange{Action: "attach", AccountID: account}, &revision),
		"detach": command(&SessionChange{Action: "detach", AccountID: account}, &revision),
	} {
		if !valid.Valid() {
			t.Errorf("%s was refused", name)
		}
	}
	for name, invalid := range map[string]Command{
		"no revision":        command(&SessionChange{Action: "list"}, nil),
		"no body":            command(nil, &revision),
		"list of an account": command(&SessionChange{Action: "list", AccountID: account}, &revision),
		"attach of nothing":  command(&SessionChange{Action: "attach"}, &revision),
		"unknown action":     command(&SessionChange{Action: "replace", AccountID: account}, &revision),
		"two bodies":         {Operation: "session", Revision: &revision, Session: &SessionChange{Action: "list"}, Recovery: "retry-db"},
		"another operation":  {Operation: "flush", Session: &SessionChange{Action: "list"}},
	} {
		if invalid.Valid() {
			t.Errorf("%s was accepted", name)
		}
	}
}
