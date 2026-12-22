package ownerjack

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/sshtunnel"
	"golang.org/x/crypto/ssh"
)

var (
	ErrDefinite  = errors.New("mcp-jack enrollment refused before request dispatch")
	ErrUncertain = errors.New("mcp-jack enrollment outcome is uncertain; inspect server state before retrying")
)

type SSHProvider interface {
	AgentSSH(context.Context, string, string) (*ssh.ClientConfig, string, []ssh.PublicKey, error)
}
type EnrollmentConfig struct {
	GatewayPort             int
	Audience, Name          string
	Invite, Seed, ServerKey []byte
	SSHServerID, SSHAccount string
	Timeout                 time.Duration
}
type Result struct {
	KID, Name string
	Admin     bool
}

type AgentSSHManager interface {
	AgentAccountSSHAt(uint64, string, string) (*ssh.ClientConfig, string, []ssh.PublicKey, error)
	Status() ownerdb.Status
	Flush(context.Context) error
}
type LocalProvider struct {
	Manager  AgentSSHManager
	Revision uint64
}

func (p LocalProvider) AgentSSH(ctx context.Context, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	if p.Manager == nil || ctx == nil || ctx.Err() != nil {
		return nil, "", nil, ErrDefinite
	}
	if err := p.Manager.Flush(ctx); err != nil {
		return nil, "", nil, ErrDefinite
	}
	status := p.Manager.Status()
	if status.Busy || status.Pending || status.Err != nil || status.Database.Revision != p.Revision || status.Database.SavedRevision != p.Revision || status.Database.Pending || status.Database.Err != nil {
		return nil, "", nil, ErrDefinite
	}
	return p.Manager.AgentAccountSSHAt(p.Revision, server, account)
}

type AttachedSSHAccessor interface {
	OwnerJackSSHAt(context.Context, uint64, string, string) (*ssh.ClientConfig, string, []ssh.PublicKey, error)
}
type AttachedProvider struct {
	Accessor AttachedSSHAccessor
	Revision uint64
}

func (p AttachedProvider) AgentSSH(ctx context.Context, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	if p.Accessor == nil {
		return nil, "", nil, ErrDefinite
	}
	return p.Accessor.OwnerJackSSHAt(ctx, p.Revision, server, account)
}

type routeState struct {
	mu   sync.Mutex
	next http.RoundTripper
	sent bool
}

func (r *routeState) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.sent = true
	r.mu.Unlock()
	resp, err := r.next.RoundTrip(req)
	if errDefiniteTransport(err) {
		r.mu.Lock()
		r.sent = false
		r.mu.Unlock()
	}
	return resp, err
}
func errDefiniteTransport(err error) bool {
	if err == nil || mcpjack.IsUncertain(err) {
		return false
	}
	return strings.Contains(err.Error(), "loopback_route_failed") || strings.Contains(err.Error(), "loopback_route_invalid")
}
func (r *routeState) dispatched() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.sent }

// BindingFingerprint returns the canonical base64url SHA-256 fingerprint used for a public key.
func BindingFingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewSeed creates a fresh Ed25519 seed and its binding-compatible mcp-jack KID.
func NewSeed() ([]byte, string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		clear(seed)
		return nil, "", ErrDefinite
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	kid := jack.KeyID(public)
	clear(private)
	return seed, kid, nil
}

// Enroll consumes and clears the caller-owned invite, seed and server key slices.
// The client library takes the invite as an immutable string, so that one copy
// cannot be cleared; it lives only for the duration of the call.
// Enrollment is deliberately non-persistent and returns only a verified result.
func Enroll(ctx context.Context, provider SSHProvider, cfg EnrollmentConfig) (Result, error) {
	defer clear(cfg.Invite)
	defer clear(cfg.Seed)
	defer clear(cfg.ServerKey)
	if ctx == nil || ctx.Err() != nil || provider == nil || cfg.GatewayPort < 1 || cfg.GatewayPort > 65535 || cfg.Timeout <= 0 || cfg.Timeout > time.Minute || len(cfg.Invite) == 0 || len(cfg.Invite) > 4096 || len(cfg.Seed) != ed25519.SeedSize || len(cfg.ServerKey) != ed25519.PublicKeySize || cfg.Name == "" || cfg.Audience == "" {
		return Result{}, ErrDefinite
	}
	invite, decodeErr := base64.RawURLEncoding.Strict().DecodeString(string(cfg.Invite))
	if decodeErr != nil || len(invite) != 32 || base64.RawURLEncoding.EncodeToString(invite) != string(cfg.Invite) {
		clear(invite)
		return Result{}, ErrDefinite
	}
	clear(invite)
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.GatewayPort))
	sshConfig, address, pins, err := provider.AgentSSH(ctx, cfg.SSHServerID, cfg.SSHAccount)
	if err != nil || sshConfig == nil || address == "" || len(pins) == 0 {
		return Result{}, ErrDefinite
	}
	return enroll(ctx, cfg, target, address, sshConfig, pins)
}

func enroll(ctx context.Context, cfg EnrollmentConfig, target, address string, sshConfig *ssh.ClientConfig, pins []ssh.PublicKey) (Result, error) {
	callCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if callCtx.Err() != nil {
		return Result{}, ErrDefinite
	}
	tunnel, err := sshtunnel.Open(callCtx, sshtunnel.Config{Address: address, ClientConfig: sshConfig, HostKeys: pins, Target: target, MaxOpens: 1, OpenTimeout: cfg.Timeout})
	if err != nil {
		return Result{}, ErrDefinite
	}
	defer tunnel.Close()
	loopback, err := mcpjack.NewLoopbackRoute(target, tunnel.Dial)
	if err != nil {
		return Result{}, ErrDefinite
	}
	signer, err := mcpjack.NewSeedSigner(cfg.Seed)
	if err != nil {
		return Result{}, ErrDefinite
	}
	defer signer.Close()
	public := signer.PublicKey()
	defer clear(public)
	kid := jack.KeyID(public)
	if signer.KID() != kid {
		return Result{}, ErrDefinite
	}
	// The gateway signs nothing for an unregistered key without a live invite, so
	// the listener on the port stays unauthenticated until the invite is sent.
	state := &routeState{next: loopback}
	serverKey := append([]byte(nil), cfg.ServerKey...)
	defer clear(serverKey)
	base := "http://" + target + "/mcp"
	c, err := client.NewClient(client.Config{BaseURL: base, Aud: cfg.Audience, ServerKey: serverKey, Signer: signer, HTTP: &http.Client{Transport: state}, Era: client.EraLegacy})
	if err != nil {
		return Result{}, ErrDefinite
	}
	response, err := c.Enroll(callCtx, string(cfg.Invite), cfg.Name, signer)
	if err != nil {
		if err != nil && state.dispatched() {
			return Result{}, ErrUncertain
		}
		return Result{}, ErrDefinite
	}
	if response.KID != kid || response.Name != cfg.Name {
		return Result{}, ErrUncertain
	}
	return Result{KID: response.KID, Name: response.Name, Admin: response.Admin}, nil
}
