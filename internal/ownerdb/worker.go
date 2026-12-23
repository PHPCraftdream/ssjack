package ownerdb

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/ownerarchive"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func (m *Manager) run() {
	defer close(m.done)
	for {
		select {
		case <-m.ctx.Done():
			return
		case id := <-m.jobs:
			ctx, cancel := m.jobContext(id)
			var err error
			switch id {
			case ":import-inspect":
				err = m.inspectImport(ctx)
			case ":import-apply":
				err = m.importArchive(ctx, false)
			case ":import-resume":
				err = m.importArchive(ctx, true)
			case ":export":
				m.mu.Lock()
				request := m.exportRequest
				m.mu.Unlock()
				if request == nil {
					err = ErrPending
				} else {
					err = m.exportArchive(ctx, *request)
				}
			case ":save":
				err = m.db.Retry()
				if err == nil {
					err = syncDatabase(ctx, m.path, m.db)
				}
			}
			cancel()
			m.mu.Lock()
			m.busy, m.err = false, err
			m.imp.cancel = nil
			m.imp.errOwned = err != nil && strings.HasPrefix(id, ":import-")
			if id == ":export" {
				m.exportRequest = nil
			}
			m.signal()
			m.mu.Unlock()
		}
	}
}

// jobContext bounds a job; import jobs also publish their cancel func so
// AbortImport can stop them before the next secret.
func (m *Manager) jobContext(id string) (context.Context, context.CancelFunc) {
	timeout := time.Minute
	m.mu.Lock()
	defer m.mu.Unlock()
	switch id {
	case ":import-inspect", ":import-apply", ":import-resume":
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(m.ctx, timeout)
	if strings.HasPrefix(id, ":import-") {
		m.imp.cancel = cancel
	}
	return ctx, cancel
}

// ReleaseImportPlan drops only no-effect RAM state owned by a departing helper.
func (m *Manager) ReleaseImportPlan(plan uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if plan == 0 || plan != m.imp.planID || m.imp.effects || m.imp.phase == ImportPartial {
		return ErrPending
	}
	return m.abortImportLocked()
}

// importStopped reports an operator abort before a context timeout.
func (m *Manager) importStopped(ctx context.Context) error {
	m.mu.Lock()
	aborted := m.imp.aborted
	m.mu.Unlock()
	if aborted {
		return ErrImportAborted
	}
	return ctx.Err()
}

// safeImportError maps everything to fixed text that cannot hold archive content.
func safeImportError(err error) error {
	switch {
	case errors.Is(err, ownerarchive.ErrAuthentication):
		return ownerarchive.ErrAuthentication
	case errors.Is(err, ownerarchive.ErrArchive), errors.Is(err, vault.ErrImportInvalid):
		return ownerarchive.ErrArchive
	case errors.Is(err, vault.ErrImportConflict):
		return vault.ErrImportConflict
	case errors.Is(err, vault.ErrImportChanged):
		return vault.ErrImportChanged
	case errors.Is(err, ErrImportAborted):
		return ErrImportAborted
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return errImportInterrupted
	case errors.Is(err, ErrPending):
		return ErrPending
	}
	return errImportFailed
}

// RetryDatabase retries encrypted local persistence, never a remote mutation.
func (m *Manager) RetryDatabase() error                  { return m.retryDatabase(nil) }
func (m *Manager) RetryDatabaseAt(expected uint64) error { return m.retryDatabase(&expected) }
func (m *Manager) retryDatabase(expected *uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.closing || m.busy {
		return ErrPending
	}
	return m.admit(expected, func() error {
		m.busy = true
		m.jobs <- ":save"
		m.signal()
		return nil
	})
}
