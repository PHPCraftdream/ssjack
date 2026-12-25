package ownerjackflow

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
)

var (
	ErrFlow               = errors.New("MCP-JACK binding operation failed")
	ErrDefinite           = errors.New("MCP-JACK enrollment definitely failed")
	ErrUncertain          = errors.New("MCP-JACK enrollment outcome is uncertain")
	ErrAdminMismatch      = errors.New("MCP-JACK administrator status mismatch")
	ErrResultVerification = errors.New("MCP-JACK enrollment result verification failed")
	ErrSave               = errors.New("MCP-JACK binding save failed")
	ErrStaleBinding       = errors.New("MCP-JACK binding is stale")
)

type Enroller interface {
	Enroll(context.Context, ownerjack.SSHProvider, ownerjack.EnrollmentConfig) (ownerjack.Result, error)
}

type EnrollerFunc func(context.Context, ownerjack.SSHProvider, ownerjack.EnrollmentConfig) (ownerjack.Result, error)

func (f EnrollerFunc) Enroll(ctx context.Context, provider ownerjack.SSHProvider, cfg ownerjack.EnrollmentConfig) (ownerjack.Result, error) {
	return f(ctx, provider, cfg)
}

type diagnosticError struct {
	kid      string
	identity error
}

func (e diagnosticError) Error() string        { return e.identity.Error() }
func (e diagnosticError) Is(target error) bool { return target == e.identity }

// Kid returns a verified or generated key identifier from a safe flow diagnostic.
func Kid(err error) string {
	var diagnostic diagnosticError
	if errors.As(err, &diagnostic) {
		return diagnostic.kid
	}
	return ""
}

type Config struct {
	AccountID, AccountName, ServerID, SSHServerID, SSHAccount string
	URL                                                       string // direct address instead of the SSH account and the port
	Audience                                                  string
	Encryption                                                string // stored form, see mcpdirectory.ParseEncryption
	Port                                                      int
	ExpectedAdmin                                             bool
	Token                                                     mcpdirectory.BindingToken
	Replace                                                   bool
	Invite, ServerKey                                         []byte
}

// routed reports exactly one of the two routes.
func (cfg Config) routed() bool {
	if cfg.URL != "" {
		return cfg.SSHServerID == "" && cfg.SSHAccount == "" && cfg.Port == 0
	}
	return cfg.SSHServerID != "" && cfg.SSHAccount != "" && cfg.Port >= 1 && cfg.Port <= 65535
}

// Session retains an enrolled private seed only in process memory until saved or cleared.
type Session struct {
	binding  mcpdirectory.JackBinding
	cfg      Config
	enrolled bool
}

func (s *Session) Clear() {
	if s == nil {
		return
	}
	clear(s.binding.Seed)
	clear(s.binding.ServerKey)
	s.binding.Clear()
	s.binding = mcpdirectory.JackBinding{}
	clear(s.cfg.Invite)
	clear(s.cfg.ServerKey)
	s.cfg = Config{}
	s.enrolled = false
}

func (s *Session) KID() string {
	if s == nil || !s.enrolled {
		return ""
	}
	return s.binding.UserKID
}

// TakeBinding hands the enrolled binding over to the caller, who clears it.
func (s *Session) TakeBinding() mcpdirectory.JackBinding {
	if s == nil || !s.enrolled {
		return mcpdirectory.JackBinding{}
	}
	binding := s.binding
	s.binding = mcpdirectory.JackBinding{}
	s.Clear()
	return binding
}

func Enroll(ctx context.Context, provider ownerjack.SSHProvider, e Enroller, cfg Config) (*Session, error) {
	defer clear(cfg.Invite)
	defer clear(cfg.ServerKey)
	if ctx == nil || ctx.Err() != nil || provider == nil && cfg.URL == "" || e == nil || cfg.AccountID == "" || cfg.AccountName == "" || cfg.ServerID == "" || !cfg.routed() || cfg.Audience == "" || len(cfg.ServerKey) != 32 || len(cfg.Invite) == 0 || (cfg.Replace && cfg.Token.IsZero()) || (!cfg.Replace && !cfg.Token.IsZero()) {
		return nil, ErrFlow
	}
	seed, kid, err := ownerjack.NewSeed()
	if err != nil {
		return nil, ErrDefinite
	}
	defer clear(seed)
	key := append([]byte(nil), cfg.ServerKey...)
	defer clear(key)
	enrollSeed := append([]byte(nil), seed...)
	defer clear(enrollSeed)
	enrollKey := append([]byte(nil), key...)
	defer clear(enrollKey)
	enrollInvite := append([]byte(nil), cfg.Invite...)
	defer clear(enrollInvite)
	result, err := e.Enroll(ctx, provider, ownerjack.EnrollmentConfig{GatewayPort: cfg.Port, Audience: cfg.Audience, Name: cfg.AccountName, Invite: enrollInvite, Seed: enrollSeed, ServerKey: enrollKey, SSHServerID: cfg.SSHServerID, SSHAccount: cfg.SSHAccount, URL: cfg.URL, Encryption: cfg.Encryption, Timeout: time.Minute})
	if err != nil {
		switch {
		case errors.Is(err, ownerjack.ErrDefinite):
			return nil, ErrDefinite
		case errors.Is(err, ownerjack.ErrUncertain):
			return nil, diagnosticError{kid: kid, identity: ErrUncertain}
		default:
			return nil, ErrFlow
		}
	}
	if result.KID != kid || result.Name != cfg.AccountName {
		return nil, diagnosticError{kid: kid, identity: ErrResultVerification}
	}
	if result.Admin != cfg.ExpectedAdmin {
		return nil, diagnosticError{kid: kid, identity: ErrAdminMismatch}
	}
	binding := mcpdirectory.JackBinding{ServerID: cfg.ServerID, AccountName: cfg.AccountName, Seed: append([]byte(nil), seed...), UserKID: kid, ServerKey: append([]byte(nil), key...), ServerKID: ownerjack.BindingFingerprint(key), Audience: cfg.Audience, Port: cfg.Port, SSHServerID: cfg.SSHServerID, SSHAccount: cfg.SSHAccount, URL: cfg.URL, Encryption: cfg.Encryption, Era: "legacy", Revision: 0, Generation: make([]byte, 16)}
	if _, err = rand.Read(binding.Generation); err != nil {
		binding.Clear()
		return nil, ErrDefinite
	}
	return &Session{binding: binding, cfg: cfg, enrolled: true}, nil
}
