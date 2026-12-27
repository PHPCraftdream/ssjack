package ownerdb

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/keyfile"
	"github.com/PHPCraftdream/ssjack/internal/ownerarchive"
	"github.com/PHPCraftdream/ssjack/internal/ownerclone"
	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/ownerpublication"
	"github.com/PHPCraftdream/ssjack/internal/sshstatus"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

func cipherDigest(path string) ([32]byte, error) {
	var result [32]byte
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > keyfile.MaxSize {
		return result, errors.New("owner database is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return result, errors.New("owner database identity changed")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, keyfile.MaxSize+1))
	if err != nil || n > keyfile.MaxSize {
		return result, errors.New("owner database ciphertext could not be checked")
	}
	copy(result[:], hash.Sum(nil))
	return result, nil
}

func syncDatabase(ctx context.Context, path string, db *vault.Session) error {
	if err := db.Flush(ctx); err != nil {
		return err
	}
	expected, err := db.SavedCipherDigest()
	if err != nil {
		return err
	}
	before, err := cipherDigest(path)
	if err != nil || before != expected {
		return errors.New("owner database changed before durable publication")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ownerpublication.Sync(path); err != nil {
		return err
	}
	after, err := cipherDigest(path)
	if err != nil || after != expected {
		return errors.New("owner database changed during durable publication")
	}
	return ctx.Err()
}

// importArchive runs steps in a fixed order on the single worker. Its return
// value becomes m.err only when destination effects exist; a failure without
// effects leaves the plan staged and the manager fully usable.
func (m *Manager) importArchive(ctx context.Context, resume bool) error {
	m.mu.Lock()
	staged := m.imp.staged
	m.mu.Unlock()
	effects := resume
	err := m.applyImport(ctx, staged, resume, &effects)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.imp.effects = effects
	if err != nil && m.imp.aborted {
		err = ErrImportAborted
	}
	switch {
	case err == nil:
		staged.Close()
		m.imp.staged, m.imp.phase, m.imp.err = nil, ImportComplete, nil
		return nil
	case !effects:
		m.imp.err = safeImportError(err)
		m.imp.phase = ImportStaged
		if errors.Is(err, ErrImportAborted) {
			m.imp.reset()
			m.imp.phase = ImportIdle
		}
		return nil
	}
	m.imp.phase, m.imp.err = ImportPartial, safeImportError(err)
	return err
}

func (m *Manager) applyImport(ctx context.Context, staged *vault.OwnerImport, resume bool, effects *bool) error {
	if err := m.importStopped(ctx); err != nil {
		return err
	}
	if err := syncDatabase(ctx, m.path, m.db); err != nil {
		return err
	}
	if resume {
		// Exact proof that everything this import wrote is still unchanged.
		if err := m.db.VerifyOwnerImportDirectory(staged); err != nil {
			return err
		}
	} else {
		if err := m.db.ApplyOwnerImportDirectory(staged); err != nil {
			return err
		}
		*effects = true
		m.mu.Lock()
		m.imp.effects = true
		m.mu.Unlock()
	}
	return syncDatabase(ctx, m.path, m.db)
}

type Snapshot struct {
	Directory    vault.DirectoryMetadata
	Status       Status
	Import       ImportStatus
	Rotation     *vault.RotationInfo
	CipherDigest [32]byte
	// Connections are the account ids in use by the running session; only a
	// reply to a session command carries them.
	Connections []string
}

func (m *Manager) Snapshot() (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.db == nil {
		return Snapshot{}, ErrPending
	}
	metadata, database, digest, err := m.db.MetadataSnapshot()
	if err != nil {
		return Snapshot{}, err
	}
	return m.ownerSnapshot(metadata, database, digest)
}

func (m *Manager) OwnerPeer(binding [32]byte) (*ownerpacket.Server, error) {
	return m.db.OwnerPeer(m.path, binding)
}
func (m *Manager) OwnerBinding() ([32]byte, error) { return m.db.OwnerBinding() }

func (m *Manager) LocalOwnerPeer(binding [32]byte) (*ownerpacket.Client, error) {
	return m.db.LocalOwnerPeer(binding)
}
func (m *Manager) MetadataSnapshot() (vault.DirectoryMetadata, vault.SessionStatus, [32]byte, error) {
	return m.db.MetadataSnapshot()
}

func (m *Manager) AgentSSHAt(expected uint64, digest [32]byte, profile string) (*ssh.ClientConfig, string, string, error) {
	return m.db.AgentSSHAt(expected, digest, profile)
}

func clonePreview(p vault.ImportPreview) vault.ImportPreview { return ownerclone.Preview(p) }

func (m *Manager) readImport(ctx context.Context, path string, password []byte) (*vault.OwnerImport, error) {
	if err := m.importStopped(ctx); err != nil {
		return nil, err
	}
	if err := syncDatabase(ctx, m.path, m.db); err != nil {
		return nil, err
	}
	opened, err := ownerarchive.ReadFile(ctx, path, password)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	return vault.ParseOwnerImport(opened)
}

func (m *Manager) SetSSHStatus(status func() sshstatus.Status) { m.db.SetSSHStatus(status) }
