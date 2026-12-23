package ownerjackflow

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
)

var (
	ErrControllerState = errors.New("MCP-JACK controller state is invalid")
	ErrBindingChanged  = errors.New("MCP-JACK binding changed")
	ErrResolve         = errors.New("MCP-JACK binding outcome could not be resolved")
	ErrRemoveSave      = errors.New("MCP-JACK removal save failed")
)

type State uint8

const (
	StateIdle State = iota
	StateStaged
	StatePendingSave
	StateDone
	StateAbandoned
)

type MutationOutcome uint8

const (
	MutationUnknown MutationOutcome = iota
	MutationApplied
	MutationNotApplied
)

type Saver interface {
	Add(string, mcpdirectory.JackBinding) (MutationOutcome, error)
	Replace(string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) (MutationOutcome, error)
	Remove(string, mcpdirectory.BindingToken) (MutationOutcome, error)
	CurrentBinding(string) (mcpdirectory.JackBindingMetadata, bool, error)
	CurrentRevision() uint64
	Flush(context.Context) error
	Durable(uint64) bool
}

// Controller methods that perform I/O run on a command goroutine while the UI
// goroutine only reads Status; state is therefore atomic.
type Controller struct {
	state             atomic.Uint32
	cfg               Config
	invite, serverKey []byte
	binding           mcpdirectory.JackBinding
	kid               string
	snapshotToken     mcpdirectory.BindingToken
	mutationPending   bool
	mutationApplied   bool
	remove            bool
	resolutionPending bool
}

func NewController() *Controller { return &Controller{} }

func (c *Controller) getState() State  { return State(c.state.Load()) }
func (c *Controller) setState(v State) { c.state.Store(uint32(v)) }
func (c *Controller) Status() State {
	if c == nil {
		return StateIdle
	}
	return c.getState()
}
func (c *Controller) KID() string {
	if c == nil || c.getState() == StateIdle || c.getState() == StateStaged || c.getState() == StateAbandoned {
		return ""
	}
	return c.kid
}

func (c *Controller) StageEnrollment(cfg Config) error {
	if c == nil || c.getState() == StateStaged || c.getState() == StatePendingSave || c.getState() == StateDone {
		clear(cfg.Invite)
		clear(cfg.ServerKey)
		return ErrControllerState
	}
	c.clearSession()
	if cfg.AccountID == "" || cfg.AccountName == "" || cfg.ServerID == "" || cfg.SSHServerID == "" || cfg.SSHAccount == "" || cfg.Audience == "" || len(cfg.ServerKey) != 32 || len(cfg.Invite) == 0 || cfg.Port < 1 || cfg.Port > 65535 || (cfg.Replace && cfg.Token.IsZero()) || (!cfg.Replace && !cfg.Token.IsZero()) {
		clear(cfg.Invite)
		clear(cfg.ServerKey)
		c.setState(StateIdle)
		return ErrFlow
	}
	c.cfg = cfg
	c.invite = append([]byte(nil), cfg.Invite...)
	c.serverKey = append([]byte(nil), cfg.ServerKey...)
	clear(cfg.Invite)
	clear(cfg.ServerKey)
	c.cfg.Invite = nil
	c.cfg.ServerKey = nil
	c.snapshotToken = cfg.Token
	c.setState(StateStaged)
	return nil
}

func (c *Controller) Confirm(ctx context.Context, provider ownerjack.SSHProvider, e Enroller, saver Saver) error {
	if c == nil || c.getState() != StateStaged || ctx == nil || ctx.Err() != nil || provider == nil || e == nil || saver == nil {
		return ErrControllerState
	}
	meta, exists, readErr := saver.CurrentBinding(c.cfg.AccountID)
	if readErr != nil {
		c.clearSession()
		c.setState(StateDone)
		return ErrResolve
	}
	if ctx.Err() != nil {
		c.clearSession()
		c.setState(StateDone)
		return ErrDefinite
	}
	if c.cfg.Replace && (!exists || meta.Token != c.snapshotToken.Encode()) || !c.cfg.Replace && exists {
		c.clearSession()
		c.setState(StateDone)
		return ErrStaleBinding
	}
	cfg := c.cfg
	cfg.Invite = c.invite
	cfg.ServerKey = c.serverKey
	s, err := Enroll(ctx, provider, e, cfg)
	clear(c.invite)
	clear(c.serverKey)
	c.invite = nil
	c.serverKey = nil
	if err != nil {
		c.setState(StateDone)
		c.kid = Kid(err)
		c.cfg = Config{}
		return err
	}
	c.binding = s.binding
	s.binding = mcpdirectory.JackBinding{}
	s.enrolled = false
	c.kid = c.binding.UserKID
	c.setState(StatePendingSave)
	c.mutationPending = true
	return c.saveEnrollment(ctx, saver)
}

func (c *Controller) saveEnrollment(ctx context.Context, saver Saver) error {
	if c.getState() != StatePendingSave || saver == nil || ctx == nil {
		return ErrControllerState
	}
	if ctx.Err() != nil {
		return ErrSave
	}
	if c.resolutionPending {
		applied, err := c.resolveEnrollment(saver)
		if err != nil {
			return err
		}
		// A retry that had an unresolved mutation only reads and resolves it.
		// A later retry may attempt the mutation if the captured state is intact.
		if !applied {
			return ErrSave
		}
	}
	if c.mutationPending {
		if ctx.Err() != nil {
			return ErrSave
		}
		if c.cfg.Replace {
			meta, exists, err := saver.CurrentBinding(c.cfg.AccountID)
			if err != nil {
				c.resolutionPending = true
				return ErrResolve
			}
			if !exists || meta.Token != c.snapshotToken.Encode() {
				return c.abandonChanged()
			}
		}
		if ctx.Err() != nil {
			return ErrSave
		}
		outcome, mutationErr := MutationUnknown, error(nil)
		if c.cfg.Replace {
			outcome, mutationErr = saver.Replace(c.cfg.AccountID, c.snapshotToken, c.binding)
		} else {
			outcome, mutationErr = saver.Add(c.cfg.AccountID, c.binding)
		}
		if mutationErr == nil && outcome == MutationApplied {
			c.mutationPending = false
			c.mutationApplied = true
		} else if mutationErr == nil && outcome == MutationNotApplied {
			// The saver guarantees that no write occurred. Keep the operation
			// pending so a later RetrySave can try again.
			return ErrSave
		} else {
			// Errors and unknown outcomes are ambiguous regardless of the
			// reported outcome; inspect current metadata before deciding.
			applied, err := c.resolveEnrollment(saver)
			if err != nil {
				return err
			}
			if !applied {
				return ErrSave
			}
		}
	}
	if !c.mutationApplied {
		return ErrSave
	}
	return c.flush(ctx, saver, ErrSave)
}

// resolveEnrollment reads the binding metadata after an ambiguous mutation.
// It returns applied=false for an absent Add target or an unchanged captured
// Replace token, leaving the mutation pending for an explicit retry.
func (c *Controller) resolveEnrollment(saver Saver) (bool, error) {
	meta, exists, err := saver.CurrentBinding(c.cfg.AccountID)
	if err != nil {
		c.resolutionPending = true
		return false, ErrResolve
	}
	if c.cfg.Replace {
		switch {
		case exists && bindingMatches(meta, c.binding):
			c.mutationPending = false
			c.mutationApplied = true
		case exists && meta.Token == c.snapshotToken.Encode():
			c.mutationPending = true
			c.mutationApplied = false
		default:
			return false, c.abandonChanged()
		}
	} else {
		switch {
		case exists && bindingMatches(meta, c.binding):
			c.mutationPending = false
			c.mutationApplied = true
		case !exists:
			c.mutationPending = true
			c.mutationApplied = false
		default:
			return false, c.abandonChanged()
		}
	}
	c.resolutionPending = false
	return c.mutationApplied, nil
}

func bindingMatches(meta mcpdirectory.JackBindingMetadata, binding mcpdirectory.JackBinding) bool {
	return meta.UserKID == binding.UserKID && meta.ServerID == binding.ServerID && meta.SSHServerID == binding.SSHServerID &&
		meta.SSHAccount == binding.SSHAccount && meta.ServerKID == binding.ServerKID && meta.Audience == binding.Audience &&
		meta.Port == binding.Port && meta.URL == binding.URL && meta.Encryption == binding.Encryption && meta.Era == binding.Era
}

func (c *Controller) flush(ctx context.Context, saver Saver, saveErr error) error {
	if ctx == nil || ctx.Err() != nil {
		return saveErr
	}
	revision := saver.CurrentRevision()
	if err := saver.Flush(ctx); err != nil || !saver.Durable(revision) {
		return saveErr
	}
	c.clearSession()
	c.setState(StateDone)
	return nil
}
func (c *Controller) RetrySave(ctx context.Context, saver Saver) error {
	if c == nil || c.getState() != StatePendingSave || saver == nil || ctx == nil {
		return ErrControllerState
	}
	if c.remove {
		return c.retryRemove(ctx, saver)
	}
	return c.saveEnrollment(ctx, saver)
}
func (c *Controller) abandonChanged() error {
	kid := c.kid
	c.clearSession()
	c.kid = kid
	c.setState(StateAbandoned)
	return diagnosticError{kid: kid, identity: ErrBindingChanged}
}

func (c *Controller) StageRemove(accountID string, token mcpdirectory.BindingToken) error {
	if c == nil || c.getState() == StateStaged || c.getState() == StatePendingSave || c.getState() == StateDone {
		return ErrControllerState
	}
	c.clearSession()
	if accountID == "" || token.IsZero() {
		c.setState(StateIdle)
		return ErrFlow
	}
	c.cfg.AccountID = accountID
	c.snapshotToken = token
	c.remove = true
	c.setState(StateStaged)
	return nil
}
func (c *Controller) ConfirmRemove(ctx context.Context, saver Saver) error {
	if c == nil || c.getState() != StateStaged || !c.remove || saver == nil || ctx == nil || ctx.Err() != nil {
		return ErrControllerState
	}
	meta, exists, err := saver.CurrentBinding(c.cfg.AccountID)
	if err != nil {
		c.clearSession()
		c.setState(StateDone)
		return ErrResolve
	}
	if !exists || meta.Token != c.snapshotToken.Encode() {
		c.clearSession()
		c.setState(StateDone)
		return ErrStaleBinding
	}
	c.setState(StatePendingSave)
	c.mutationPending = true
	return c.retryRemove(ctx, saver)
}
func (c *Controller) retryRemove(ctx context.Context, saver Saver) error {
	if c.getState() != StatePendingSave || !c.remove || saver == nil || ctx == nil {
		return ErrControllerState
	}
	if ctx.Err() != nil {
		return ErrRemoveSave
	}
	if c.resolutionPending {
		meta, exists, err := saver.CurrentBinding(c.cfg.AccountID)
		if err != nil {
			return ErrResolve
		}
		switch {
		case !exists:
			c.mutationPending = false
			c.mutationApplied = true
		case meta.Token == c.snapshotToken.Encode():
			c.mutationPending = true
			c.resolutionPending = false
		default:
			c.clearSession()
			c.setState(StateAbandoned)
			return ErrStaleBinding
		}
		c.resolutionPending = false
	}
	if c.mutationPending {
		if ctx.Err() != nil {
			return ErrRemoveSave
		}
		outcome, mutationErr := saver.Remove(c.cfg.AccountID, c.snapshotToken)
		if mutationErr == nil && outcome == MutationApplied {
			c.mutationPending = false
			c.mutationApplied = true
		} else if mutationErr == nil && outcome == MutationNotApplied {
			return ErrRemoveSave
		} else {
			meta, exists, readErr := saver.CurrentBinding(c.cfg.AccountID)
			if readErr != nil {
				c.resolutionPending = true
				return ErrResolve
			}
			switch {
			case !exists:
				c.mutationPending = false
				c.mutationApplied = true
			case meta.Token == c.snapshotToken.Encode():
				return ErrRemoveSave
			default:
				c.clearSession()
				c.setState(StateAbandoned)
				return ErrStaleBinding
			}
		}
	}
	if !c.mutationApplied {
		return ErrRemoveSave
	}
	return c.flush(ctx, saver, ErrRemoveSave)
}

func (c *Controller) Abandon() string {
	if c == nil {
		return ""
	}
	kid := c.KID()
	c.clearSession()
	c.kid = kid
	c.setState(StateAbandoned)
	return kid
}
func (c *Controller) clearSession() {
	clear(c.invite)
	clear(c.serverKey)
	clear(c.binding.Seed)
	clear(c.binding.ServerKey)
	c.binding.Clear()
	c.invite = nil
	c.serverKey = nil
	c.binding = mcpdirectory.JackBinding{}
	c.cfg = Config{}
	c.snapshotToken = mcpdirectory.BindingToken{}
	c.mutationPending = false
	c.resolutionPending = false
	c.mutationApplied = false
	c.remove = false
	c.kid = ""
}
