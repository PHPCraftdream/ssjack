package ownerjackflow

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"golang.org/x/crypto/ssh"
)

type fakeProvider struct{}

func (fakeProvider) AgentSSH(context.Context, string, string) (*ssh.ClientConfig, string, []ssh.PublicKey, error) {
	return nil, "", nil, nil
}

type fakeEnroll struct {
	calls                                  int
	admin                                  bool
	err                                    error
	mutatedInvite, mutatedSeed, mutatedKey []byte
}

func (f *fakeEnroll) Enroll(_ context.Context, _ ownerjack.SSHProvider, cfg ownerjack.EnrollmentConfig) (ownerjack.Result, error) {
	f.calls++
	f.mutatedInvite = cfg.Invite
	f.mutatedSeed = cfg.Seed
	f.mutatedKey = cfg.ServerKey
	if f.err != nil {
		return ownerjack.Result{}, f.err
	}
	key := ed25519.NewKeyFromSeed(cfg.Seed)
	defer clear(key)
	return ownerjack.Result{KID: jack.KeyID(key.Public().(ed25519.PublicKey)), Name: cfg.Name, Admin: f.admin}, nil
}

func cfg() Config {
	return Config{AccountID: "account", AccountName: "agent", ServerID: "server", SSHServerID: "ssh", SSHAccount: "agent", Audience: "audience", Port: 8080, ExpectedAdmin: true, Invite: []byte("test-invite"), ServerKey: make([]byte, ed25519.PublicKeySize)}
}
func validToken(t *testing.T) mcpdirectory.BindingToken {
	t.Helper()
	var raw [40]byte
	binary.BigEndian.PutUint64(raw[:8], 1)
	raw[8] = 1
	token, err := mcpdirectory.ParseBindingToken(base64.RawURLEncoding.EncodeToString(raw[:]))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestEnrollerFuncAndSessionKID(t *testing.T) {
	fake := &fakeEnroll{admin: true}
	fn := EnrollerFunc(fake.Enroll)
	s, err := Enroll(context.Background(), fakeProvider{}, fn, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if s.KID() == "" {
		t.Fatal("session KID missing")
	}
	s.Clear()
	if s.KID() != "" {
		t.Fatal("session KID survived clear")
	}
}

func TestEnrollChecksReturnedAdminAgainstExpectedBothWays(t *testing.T) {
	for _, tc := range []struct{ expected, returned bool }{{true, false}, {false, true}, {true, true}, {false, false}} {
		c := cfg()
		c.ExpectedAdmin = tc.expected
		e := &fakeEnroll{admin: tc.returned}
		s, err := Enroll(context.Background(), fakeProvider{}, e, c)
		if tc.expected != tc.returned {
			if !errors.Is(err, ErrAdminMismatch) || s != nil || Kid(err) == "" || err.Error() != ErrAdminMismatch.Error() {
				t.Fatalf("expected mismatch, got session=%v err=%v", s, err)
			}
		} else if err != nil {
			t.Fatalf("matching admin rejected: %v", err)
		} else {
			s.Clear()
		}
	}
}

func TestEnrollVerifiesIdentityBeforeAdminMismatch(t *testing.T) {
	c := cfg()
	e := &wrongIdentityAndAdmin{fake: &fakeEnroll{admin: false}}
	if _, err := Enroll(context.Background(), fakeProvider{}, e, c); !errors.Is(err, ErrResultVerification) || errors.Is(err, ErrAdminMismatch) {
		t.Fatalf("wrong identity and admin should fail identity verification first, got %v", err)
	}
}

type wrongIdentityAndAdmin struct{ fake *fakeEnroll }

func (b *wrongIdentityAndAdmin) Enroll(ctx context.Context, p ownerjack.SSHProvider, c ownerjack.EnrollmentConfig) (ownerjack.Result, error) {
	result, err := b.fake.Enroll(ctx, p, c)
	result.KID = "wrong"
	result.Name = "wrong-name"
	return result, err
}

func TestEnrollMapsDefiniteUncertainAndVerificationErrors(t *testing.T) {
	for _, tc := range []struct{ in, want error }{{ownerjack.ErrDefinite, ErrDefinite}, {ownerjack.ErrUncertain, ErrUncertain}} {
		e := &fakeEnroll{err: tc.in}
		c := cfg()
		_, err := Enroll(context.Background(), fakeProvider{}, e, c)
		if !errors.Is(err, tc.want) {
			t.Fatalf("got %v want fixed sentinel", err)
		}
		if errors.Is(tc.want, ErrUncertain) && (Kid(err) == "" || err.Error() != ErrUncertain.Error()) {
			t.Fatalf("uncertain diagnostic missing safe KID: %v", err)
		}
		if !allZero(c.Invite) || !allZero(c.ServerKey) {
			t.Fatal("input secrets not consumed")
		}
	}
	e := &fakeEnroll{admin: true}
	c := cfg()
	// Alter the exact result returned to exercise verification, rather than error handling.
	e.admin = true
	if _, err := Enroll(context.Background(), fakeProvider{}, badResult{fake: e}, c); !errors.Is(err, ErrResultVerification) {
		t.Fatalf("got %v", err)
	}
}

type badResult struct{ fake *fakeEnroll }

func (b badResult) Enroll(ctx context.Context, p ownerjack.SSHProvider, c ownerjack.EnrollmentConfig) (ownerjack.Result, error) {
	result, err := b.fake.Enroll(ctx, p, c)
	result.KID = "wrong"
	return result, err
}
func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestEnrollConsumesCallerAndEnrollerSecrets(t *testing.T) {
	e := &fakeEnroll{admin: true}
	c := cfg()
	s, err := Enroll(context.Background(), fakeProvider{}, e, c)
	if err != nil {
		t.Fatal(err)
	}
	if !allZero(c.Invite) || !allZero(c.ServerKey) || !allZero(e.mutatedInvite) || !allZero(e.mutatedSeed) || !allZero(e.mutatedKey) {
		t.Fatal("secret bytes were not cleared")
	}
	s.Clear()
}
