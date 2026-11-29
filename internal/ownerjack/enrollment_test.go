package ownerjack

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"golang.org/x/crypto/ssh"
)

type providerFixture struct {
	status  ownerdb.Status
	config  *ssh.ClientConfig
	address string
	pins    []ssh.PublicKey
	calls   int
}

func (f *providerFixture) Status() ownerdb.Status      { return f.status }
func (f *providerFixture) Flush(context.Context) error { return nil }
func (f *providerFixture) AgentAccountSSHAt(revision uint64, server, account string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	f.calls++
	if revision != 17 || server != "ssh-server" || account != "agent" {
		return nil, "", nil, ErrDefinite
	}
	return f.config, f.address, f.pins, nil
}

func TestLocalProviderUsesExactSavedAgentAccount(t *testing.T) {
	f := &providerFixture{status: ownerdb.Status{Database: ownerdb.Status{}.Database}}
	f.status.Database.Revision, f.status.Database.SavedRevision = 17, 17
	f.address = "fixture.invalid:22"
	p := LocalProvider{Manager: f, Revision: 17}
	_, address, _, err := p.AgentSSH(context.Background(), "ssh-server", "agent")
	if err != nil || address != f.address || f.calls != 1 {
		t.Fatal("agent provider did not use the exact selected account")
	}
	f.status.Busy = true
	if _, _, _, err = p.AgentSSH(context.Background(), "ssh-server", "agent"); err == nil || f.calls != 1 {
		t.Fatal("busy database reached SSH accessor")
	}
}

func TestNewSeedAndBindingFingerprint(t *testing.T) {
	seed, kid, err := NewSeed()
	if err != nil || len(seed) != ed25519.SeedSize || kid == "" {
		t.Fatal("fresh enrollment seed identity was not created")
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	if kid != jack.KeyID(private.Public().(ed25519.PublicKey)) {
		t.Fatal("seed KID does not match generated public key")
	}
	if BindingFingerprint(private.Public().(ed25519.PublicKey)) != kid {
		t.Fatal("binding fingerprint does not match public-key identity")
	}
}

func TestEnrollmentInputWipingAndPreflightRefusal(t *testing.T) {
	invite := []byte("fixture-invite")
	seed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	serverKey := bytes.Repeat([]byte{2}, ed25519.PublicKeySize)
	_, err := Enroll(context.Background(), nil, EnrollmentConfig{Invite: invite, Seed: seed, ServerKey: serverKey, Timeout: time.Second})
	if err != ErrDefinite || !bytes.Equal(invite, make([]byte, len(invite))) || !bytes.Equal(seed, make([]byte, len(seed))) || !bytes.Equal(serverKey, make([]byte, len(serverKey))) {
		t.Fatal("preflight did not refuse and wipe caller input")
	}
}
