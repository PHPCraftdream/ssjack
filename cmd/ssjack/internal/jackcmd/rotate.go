package jackcmd

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
)

// rotate replaces the key of the selected account on the server and in the
// database. Without a clear answer both keys are tried, so the database always
// gets the key that the server knows.
func (s *session) rotate() error {
	state, err := s.read()
	if err != nil {
		return err
	}
	server, signer, err := s.connect()
	if err != nil {
		return err
	}
	defer signer.Close()
	defer server.Close()
	account, err := state.account(s.server, s.account)
	if err != nil {
		return err
	}
	current, _ := state.binding(account.ID)
	token, err := mcpdirectory.ParseBindingToken(current.Token)
	if err != nil {
		return err
	}

	next := signer.Binding()
	defer func() { next.Clear() }()
	next.Revision = 0
	if next.Seed, _, err = ownerjack.NewSeed(); err != nil {
		return err
	}
	if _, err := rand.Read(next.Generation); err != nil {
		return err
	}
	replacement, err := newSigner(&next)
	if err != nil {
		return err
	}
	defer replacement.Close()

	result, err := server.RotateKey(s.ctx, replacement)
	if err != nil {
		switch reason := server.Explain(err); {
		case !errors.Is(reason, ownerjack.ErrUnknownResult):
			return fmt.Errorf("the key was not changed: %w", reason)
		case s.knows(state.revision, next, replacement):
		case s.knows(state.revision, next, signer):
			return errors.New("the key was not changed; you can repeat the command")
		default:
			return fmt.Errorf("the server did not answer; run jack whoami later. If the old key %s is refused, the server has the lost key %s: revoke it and enroll again", signer.KID(), replacement.KID())
		}
	} else if result.KID != replacement.KID() {
		return errors.New("the server answered with another key; check the users of the server")
	}
	if err := s.save(account.ID, token, next); err != nil {
		return fmt.Errorf("the server has the new key %s, but %w; revoke it and enroll again", replacement.KID(), err)
	}
	return s.print(map[string]any{"kid": replacement.KID(), "previous_kid": signer.KID()})
}

func (s *session) knows(revision uint64, binding mcpdirectory.JackBinding, signer *mcpdirectory.JackSigner) bool {
	server, err := ownerjack.Connect(s.ctx, s.owner.JackProvider(revision), binding, signer)
	if err != nil {
		return false
	}
	defer server.Close()
	who, err := server.WhoAmI(s.ctx)
	return err == nil && who.KID == signer.KID()
}
