package ownerdb

import (
	"context"
	"errors"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// SessionControl changes the remote MCP connections of the session that keeps
// the database open. Only the owner channel reaches it, never MCP.
type SessionControl interface {
	Attach(ctx context.Context, accountID string) error
	Detach(ctx context.Context, accountID string) error
	// Attached returns the account ids of the connections in use.
	Attached() []string
}

var (
	ErrNoSession  = errors.New("no running session keeps this database open")
	ErrConnection = errors.New("the session could not attach or detach this connection")
)

// SetSessionControl gives the owner channel the running session.
func (m *Manager) SetSessionControl(control SessionControl) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.session = control
}

func (m *Manager) sessionControl() SessionControl {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

// ChangeSession attaches or detaches a connection, or with "list" only checks
// that there is a session. expected is the revision the owner looked at.
func (m *Manager) ChangeSession(ctx context.Context, expected uint64, action, accountID string) error {
	control := m.sessionControl()
	if control == nil {
		return ErrNoSession
	}
	_, status, _, err := m.MetadataSnapshot()
	if err != nil || status.Revision != expected {
		return vault.ErrOwnerRevision
	}
	switch action {
	case "list":
		return nil
	case "attach":
		return control.Attach(ctx, accountID)
	case "detach":
		return control.Detach(ctx, accountID)
	}
	return ErrConnection
}

// SessionConnections returns the account ids of the connections in use.
func (m *Manager) SessionConnections() []string {
	if control := m.sessionControl(); control != nil {
		return control.Attached()
	}
	return nil
}

// RemoteMCPCaptureAt captures connections at the saved revision, for a launch
// while the session runs.
func (m *Manager) RemoteMCPCaptureAt(ctx context.Context, expected uint64, digest [32]byte, profile string, bindings []mcpdirectory.Binding) (*mcpgrant.Capture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.closing || m.busy || m.db == nil {
		return nil, ErrPending
	}
	return m.db.RemoteMCPCaptureAt(ctx, expected, digest, profile, bindings)
}
