package jackcmd

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/vault"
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

// encryption changes only the mode of the stored connection. The server is
// asked in the new mode first, so a wrong choice cannot lock the owner out.
func (s *session) encryption() error {
	mode, err := mcpdirectory.ParseEncryption(s.values["mode"])
	if err != nil {
		return ErrArguments
	}
	state, err := s.read()
	if err != nil {
		return err
	}
	account, err := state.account(s.server, s.account)
	if err != nil {
		return err
	}
	current, bound := state.binding(account.ID)
	if !bound {
		return errors.New("this account has no mcp-jack key; use jack enroll, import or keygen")
	}
	token, err := mcpdirectory.ParseBindingToken(current.Token)
	if err != nil {
		return err
	}
	stored, err := s.owner.ExportCredentialAt(s.ctx, state.revision, vault.CredentialID{Kind: "jack", ID: account.ID})
	if err != nil {
		return errors.New("the stored mcp-jack key cannot be used now; the database changed or is busy")
	}
	next := stored.Jack
	next.Seed, next.Encryption, next.Revision, next.Generation = stored.Value, mode, 0, make([]byte, 16)
	defer next.Clear()
	if _, err := rand.Read(next.Generation); err != nil {
		return err
	}
	if mcpdirectory.NeedsEncryption(next.URL) && mode != "required" {
		return fmt.Errorf("the mode was not changed: %w", errOpenHTTP)
	}
	signer, err := newSigner(&next)
	if err != nil {
		return err
	}
	defer signer.Close()
	if !s.has("no-check") {
		if err := s.accepted(state.revision, next, signer); err != nil {
			return fmt.Errorf("the mode was not changed: %w", err)
		}
	}
	if err := s.save(account.ID, token, next); err != nil {
		return err
	}
	return s.print(map[string]any{"kid": signer.KID(), "encryption": mcpdirectory.EncryptionMode(mode)})
}

func (s *session) accepted(revision uint64, binding mcpdirectory.JackBinding, signer *mcpdirectory.JackSigner) error {
	server, err := ownerjack.Connect(s.ctx, s.owner.JackProvider(revision), binding, signer)
	if err != nil {
		return err
	}
	defer server.Close()
	_, err = server.WhoAmI(s.ctx)
	return server.Explain(err)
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
