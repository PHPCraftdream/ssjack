package ownerjackflow

import (
	"context"
	"errors"
	"testing"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
)

type controllerSaver struct {
	addCalls, replaceCalls, removeCalls, readCalls, flushCalls int
	meta                                                       mcpdirectory.JackBindingMetadata
	exists                                                     bool
	readErr, mutationErr, flushErr                             error
	durable                                                    bool
	revision                                                   uint64
	mutate                                                     bool
	removeMode                                                 int
	reportRemoveOutcome                                        bool
	removeOutcome                                              MutationOutcome
}

func bindingMetadataForTest(b mcpdirectory.JackBinding) mcpdirectory.JackBindingMetadata {
	return mcpdirectory.JackBindingMetadata{UserKID: b.UserKID, ServerID: b.ServerID, SSHServerID: b.SSHServerID, SSHAccount: b.SSHAccount, Audience: b.Audience, Port: b.Port, Era: b.Era, ServerKID: b.ServerKID}
}
func (s *controllerSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	if s.mutate {
		s.meta, s.exists = bindingMetadataForTest(b), true
		s.meta.Token = "new"
	}
	if s.mutationErr != nil {
		return MutationUnknown, s.mutationErr
	}
	return MutationApplied, nil
}
func (s *controllerSaver) Replace(_ string, _ mcpdirectory.BindingToken, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.replaceCalls++
	if s.mutate {
		s.meta, s.exists = bindingMetadataForTest(b), true
		s.meta.Token = "new"
	}
	if s.mutationErr != nil {
		return MutationUnknown, s.mutationErr
	}
	return MutationApplied, nil
}
func (s *controllerSaver) Remove(_ string, _ mcpdirectory.BindingToken) (MutationOutcome, error) {
	s.removeCalls++
	if s.removeMode == 0 {
		s.exists = false
	} else if s.removeMode == 2 {
		s.meta.Token = "different"
	}
	if s.reportRemoveOutcome {
		return s.removeOutcome, s.mutationErr
	}
	if s.mutationErr != nil {
		return MutationUnknown, s.mutationErr
	}
	return MutationApplied, nil
}
func (s *controllerSaver) CurrentBinding(string) (mcpdirectory.JackBindingMetadata, bool, error) {
	s.readCalls++
	return s.meta, s.exists, s.readErr
}
func (s *controllerSaver) CurrentRevision() uint64     { return s.revision }
func (s *controllerSaver) Flush(context.Context) error { s.flushCalls++; return s.flushErr }
func (s *controllerSaver) Durable(uint64) bool         { return s.durable }

type unknownNilSaver struct {
	*controllerSaver
	mutate bool
}

func (s *unknownNilSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	if s.mutate {
		s.meta, s.exists = bindingMetadataForTest(b), true
		s.meta.Token = "new"
	}
	return MutationUnknown, nil
}

type reportedOutcomeSaver struct {
	*controllerSaver
	outcome   MutationOutcome
	mutate    bool
	readCalls int
}

func (s *reportedOutcomeSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	if s.mutate {
		s.meta, s.exists = bindingMetadataForTest(b), true
		s.meta.Token = "new"
	}
	return s.outcome, s.mutationErr
}
func (s *reportedOutcomeSaver) Replace(_ string, _ mcpdirectory.BindingToken, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.replaceCalls++
	if s.mutate {
		s.meta, s.exists = bindingMetadataForTest(b), true
		s.meta.Token = "new"
	}
	return s.outcome, s.mutationErr
}
func (s *reportedOutcomeSaver) CurrentBinding(string) (mcpdirectory.JackBindingMetadata, bool, error) {
	s.readCalls++
	return s.meta, s.exists, s.readErr
}

type captureSecretsSaver struct {
	*controllerSaver
	seed, serverKey []byte
}

func (s *captureSecretsSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	s.seed, s.serverKey = b.Seed, b.ServerKey
	return MutationApplied, nil
}

type readbackFailureSaver struct {
	*controllerSaver
	readCalls int
	failRead  int
}

func (s *readbackFailureSaver) CurrentBinding(id string) (mcpdirectory.JackBindingMetadata, bool, error) {
	s.readCalls++
	if s.readCalls == s.failRead {
		return mcpdirectory.JackBindingMetadata{}, false, errors.New("private")
	}
	return s.controllerSaver.CurrentBinding(id)
}

func (s *readbackFailureSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	s.meta, s.exists = bindingMetadataForTest(b), true
	return MutationUnknown, errors.New("private")
}

func (s *readbackFailureSaver) Remove(_ string, _ mcpdirectory.BindingToken) (MutationOutcome, error) {
	s.removeCalls++
	if s.removeCalls == 1 {
		return MutationUnknown, errors.New("private")
	}
	s.exists = false
	return MutationApplied, nil
}

type resolveOurKidSaver struct{ *controllerSaver }

func (s *resolveOurKidSaver) Add(_ string, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	s.meta, s.exists = bindingMetadataForTest(b), true
	return MutationUnknown, errors.New("private")
}

type replaceOurKidSaver struct{ *controllerSaver }

func (s *replaceOurKidSaver) Replace(_ string, _ mcpdirectory.BindingToken, b mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.replaceCalls++
	s.meta, s.exists = bindingMetadataForTest(b), true
	s.meta.Token = "changed"
	return MutationUnknown, errors.New("private")
}

func stagedController(t *testing.T) (*Controller, *fakeEnroll) {
	t.Helper()
	c := NewController()
	if err := c.StageEnrollment(cfg()); err != nil {
		t.Fatal(err)
	}
	return c, &fakeEnroll{admin: true}
}
func readySaver() *controllerSaver { return &controllerSaver{durable: true} }

func TestControllerRevisionZeroEnrollOnceAddOnce(t *testing.T) {
	c, e := stagedController(t)
	s := readySaver()
	if err := c.Confirm(context.Background(), fakeProvider{}, e, s); err != nil {
		t.Fatal(err)
	}
	if e.calls != 1 || s.addCalls != 1 || c.Status() != StateDone {
		t.Fatalf("enroll=%d add=%d state=%v", e.calls, s.addCalls, c.Status())
	}
}
func TestControllerSuccessfulSaveClearsSecretsAndCompletes(t *testing.T) {
	c, e := stagedController(t)
	s := &captureSecretsSaver{controllerSaver: readySaver()}
	if err := c.Confirm(context.Background(), fakeProvider{}, e, s); err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{s.seed, s.serverKey} {
		if len(secret) == 0 {
			t.Fatal("save did not capture secret backing buffer")
		}
		for _, b := range secret {
			if b != 0 {
				t.Fatal("successful save retained binding secret")
			}
		}
	}
	if c.Status() != StateDone || len(c.binding.Seed) != 0 || len(c.binding.ServerKey) != 0 || len(c.invite) != 0 || len(c.serverKey) != 0 || c.cfg.AccountID != "" {
		t.Fatal("successful save did not complete and clear session")
	}
}
func TestControllerAdminMismatchDoesNotSave(t *testing.T) {
	c := NewController()
	in := cfg()
	in.ExpectedAdmin = true
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	e := &fakeEnroll{admin: false}
	s := readySaver()
	if err := c.Confirm(context.Background(), fakeProvider{}, e, s); !errors.Is(err, ErrAdminMismatch) || Kid(err) == "" {
		t.Fatalf("admin mismatch diagnostics: %v", err)
	}
	if s.addCalls != 0 || e.calls != 1 {
		t.Fatal("admin mismatch reached save")
	}
}
func TestControllerResultVerificationRetainsOrphanKID(t *testing.T) {
	c, _ := stagedController(t)
	err := c.Confirm(context.Background(), fakeProvider{}, badResult{fake: &fakeEnroll{admin: true}}, readySaver())
	if !errors.Is(err, ErrResultVerification) || Kid(err) == "" || c.KID() == "" {
		t.Fatalf("verification failure lost KID: %v", err)
	}
}
func TestControllerStageAndConfirmConsumeBuffers(t *testing.T) {
	in := cfg()
	c := NewController()
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{in.Invite, in.ServerKey} {
		for _, b := range value {
			if b != 0 {
				t.Fatal("stage retained caller buffer")
			}
		}
	}
}
func TestControllerDefiniteAndUncertainEnrollmentErrorsDoNotWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   error
		want error
		kid  bool
	}{{"definite", ownerjack.ErrDefinite, ErrDefinite, false}, {"uncertain", ownerjack.ErrUncertain, ErrUncertain, true}} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := stagedController(t)
			e := &fakeEnroll{err: tc.in}
			s := readySaver()
			err := c.Confirm(context.Background(), fakeProvider{}, e, s)
			if !errors.Is(err, tc.want) || (Kid(err) != "") != tc.kid || s.addCalls != 0 || s.flushCalls != 0 {
				t.Fatalf("bad enrollment classification: %v", err)
			}
		})
	}
}
func TestControllerAbandonStagedClearsWithoutEnrollment(t *testing.T) {
	c, e := stagedController(t)
	if got := c.Abandon(); got != "" || c.KID() != "" || c.Status() != StateAbandoned || e.calls != 0 {
		t.Fatal("staged abandon state incorrect")
	}
}
func TestControllerAddReadbackAppliedRetryFlushOnly(t *testing.T) {
	c, e := stagedController(t)
	base := &controllerSaver{mutationErr: errors.New("private"), durable: true}
	s := &resolveOurKidSaver{controllerSaver: base}
	if err := c.Confirm(context.Background(), fakeProvider{}, e, s); err != nil || s.addCalls != 1 || e.calls != 1 || s.flushCalls != 1 {
		t.Fatalf("applied add was repeated: %v", err)
	}
}

type notAppliedAddSaver struct{ *controllerSaver }

func (s *notAppliedAddSaver) Add(string, mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	if s.mutationErr != nil {
		return MutationNotApplied, s.mutationErr
	}
	return MutationApplied, nil
}
func TestControllerAddReadbackAbsentRetryMutatesOnceMore(t *testing.T) {
	c, e := stagedController(t)
	base := &controllerSaver{mutationErr: errors.New("private")}
	s := &notAppliedAddSaver{controllerSaver: base}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) {
		t.Fatal("expected retryable save")
	}
	s.mutationErr, s.durable = nil, true
	if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 2 || e.calls != 1 {
		t.Fatalf("retry failed or reenrolled: %v", err)
	}
}

// otherBindingAppearsSaver fails the mutation and then shows another identity.
type otherBindingAppearsSaver struct{ *controllerSaver }

func (s *otherBindingAppearsSaver) Add(string, mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.addCalls++
	s.meta, s.exists = mcpdirectory.JackBindingMetadata{UserKID: "other", Token: "other"}, true
	return MutationUnknown, errors.New("private")
}

func TestControllerChangedBindingAbandonsWithKID(t *testing.T) {
	c, e := stagedController(t)
	s := &otherBindingAppearsSaver{controllerSaver: &controllerSaver{}}
	err := c.Confirm(context.Background(), fakeProvider{}, e, s)
	if !errors.Is(err, ErrBindingChanged) || Kid(err) == "" || c.Status() != StateAbandoned {
		t.Fatalf("changed result: %v", err)
	}
}
func TestControllerReplaceRetryUsesCapturedToken(t *testing.T) {
	c := NewController()
	in := cfg()
	in.Replace, in.Token = true, validToken(t)
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	e := &fakeEnroll{admin: true}
	base := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: in.Token.Encode()}, mutationErr: errors.New("private"), durable: true}
	s := &notAppliedReplaceSaver{controllerSaver: base}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) {
		t.Fatal("expected save retry")
	}
	s.mutationErr = nil
	if err := c.RetrySave(context.Background(), s); err != nil || s.replaceCalls != 2 || e.calls != 1 {
		t.Fatalf("replace retry repeated enrollment or failed: %v", err)
	}
}

type notAppliedReplaceSaver struct{ *controllerSaver }

func (s *notAppliedReplaceSaver) Replace(string, mcpdirectory.BindingToken, mcpdirectory.JackBinding) (MutationOutcome, error) {
	s.replaceCalls++
	if s.mutationErr != nil {
		return MutationNotApplied, s.mutationErr
	}
	return MutationApplied, nil
}
func TestControllerReplaceAppliedReadbackDoesNotRepeat(t *testing.T) {
	c := NewController()
	in := cfg()
	in.Replace, in.Token = true, validToken(t)
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	s := &replaceOurKidSaver{controllerSaver: &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: in.Token.Encode()}, durable: true}}
	if err := c.Confirm(context.Background(), fakeProvider{}, &fakeEnroll{admin: true}, s); err != nil || s.replaceCalls != 1 {
		t.Fatalf("replace readback failed: %v", err)
	}
}
func TestControllerReplaceStaleTokenDoesNotEnroll(t *testing.T) {
	c := NewController()
	in := cfg()
	in.Replace, in.Token = true, validToken(t)
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	e := &fakeEnroll{admin: true}
	s := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: "changed"}}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrStaleBinding) || e.calls != 0 || s.replaceCalls != 0 {
		t.Fatal("stale replace enrolled or mutated")
	}
}
func TestControllerNoMutationOnStaleCapturedRemove(t *testing.T) {
	token := validToken(t)
	c := NewController()
	if err := c.StageRemove("account", token); err != nil {
		t.Fatal(err)
	}
	s := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: "different"}}
	if !errors.Is(c.ConfirmRemove(context.Background(), s), ErrStaleBinding) || s.removeCalls != 0 {
		t.Fatal("stale removal attempted")
	}
}
func TestControllerRemoveOutcomesResolved(t *testing.T) {
	token := validToken(t)
	for _, tc := range []struct {
		name string
		mode int
		want error
	}{{"gone", 0, nil}, {"same", 1, ErrRemoveSave}, {"changed", 2, ErrStaleBinding}} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewController()
			if err := c.StageRemove("account", token); err != nil {
				t.Fatal(err)
			}
			s := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: token.Encode()}, mutationErr: errors.New("private"), durable: true, removeMode: tc.mode}
			if err := c.ConfirmRemove(context.Background(), s); !errors.Is(err, tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
func TestControllerRemoveMutationErrorsAlwaysReadBackRegardlessOfOutcome(t *testing.T) {
	token := validToken(t)
	for _, tc := range []struct {
		name        string
		outcome     MutationOutcome
		mode        int
		mutationErr bool
	}{{"applied/gone", MutationApplied, 0, true}, {"not-applied/gone", MutationNotApplied, 0, true}, {"applied/same-token", MutationApplied, 1, true}, {"not-applied/same-token", MutationNotApplied, 1, true}, {"unknown-nil/gone", MutationUnknown, 0, false}} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewController()
			if err := c.StageRemove("account", token); err != nil {
				t.Fatal(err)
			}
			var mutationErr error
			if tc.mutationErr {
				mutationErr = errors.New("private")
			}
			s := &controllerSaver{
				exists: true, meta: mcpdirectory.JackBindingMetadata{Token: token.Encode()},
				mutationErr: mutationErr, durable: true, flushErr: errors.New("private"),
				removeMode: tc.mode, reportRemoveOutcome: true, removeOutcome: tc.outcome,
			}
			if err := c.ConfirmRemove(context.Background(), s); !errors.Is(err, ErrRemoveSave) || s.removeCalls != 1 {
				t.Fatalf("mutation error was not resolved from metadata: err=%v removes=%d", err, s.removeCalls)
			}
			if s.readCalls != 2 {
				t.Fatalf("outcome %v did not read back exactly once: reads=%d", tc.outcome, s.readCalls)
			}
			if tc.mode == 0 {
				if s.flushCalls != 1 {
					t.Fatal("gone binding was not treated as applied for flush")
				}
				s.flushErr = nil
				if err := c.RetrySave(context.Background(), s); err != nil || s.removeCalls != 1 || s.flushCalls != 2 {
					t.Fatalf("applied removal retry repeated mutation or failed: %v removes=%d flushes=%d", err, s.removeCalls, s.flushCalls)
				}
				return
			}
			if s.flushCalls != 0 {
				t.Fatal("same-token binding was not left pending for retry")
			}
			s.mutationErr, s.removeMode, s.reportRemoveOutcome, s.flushErr = nil, 0, false, nil
			if err := c.RetrySave(context.Background(), s); err != nil || s.removeCalls != 2 || s.flushCalls != 1 {
				t.Fatalf("same-token removal retry failed: %v removes=%d flushes=%d", err, s.removeCalls, s.flushCalls)
			}
		})
	}
}

func TestControllerPendingBlocksOverwrite(t *testing.T) {
	c, e := stagedController(t)
	s := &controllerSaver{mutationErr: errors.New("private")}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) || !errors.Is(c.StageEnrollment(cfg()), ErrControllerState) || !errors.Is(c.StageRemove("account", validToken(t)), ErrControllerState) {
		t.Fatal("pending controller accepted replacement action")
	}
	if s.addCalls != 1 || e.calls != 1 {
		t.Fatal("pending operation repeated")
	}
}
func TestControllerResolutionReadErrorRetriesReadBeforeMutation(t *testing.T) {
	c, e := stagedController(t)
	s := &readbackFailureSaver{controllerSaver: &controllerSaver{durable: true}, failRead: 2}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrResolve) {
		t.Fatal("expected resolution error")
	}
	if s.addCalls != 1 || s.readCalls != 2 {
		t.Fatal("initial mutation/readback sequence incorrect")
	}
	if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 1 || e.calls != 1 || s.readCalls != 3 {
		t.Fatalf("readback retry repeated mutation or failed: %v", err)
	}
}
func TestControllerFlushFailureRetriesFlushOnly(t *testing.T) {
	c, e := stagedController(t)
	s := &controllerSaver{mutate: true, durable: true, flushErr: errors.New("private")}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) {
		t.Fatal("expected flush failure")
	}
	s.flushErr = nil
	if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 1 || e.calls != 1 || s.flushCalls != 2 {
		t.Fatalf("flush retry repeated mutation: %v", err)
	}
}
func TestControllerRemoveFlushFailureRetriesFlushOnly(t *testing.T) {
	token := validToken(t)
	c := NewController()
	_ = c.StageRemove("account", token)
	s := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: token.Encode()}, durable: true, flushErr: errors.New("private"), removeMode: 1}
	if !errors.Is(c.ConfirmRemove(context.Background(), s), ErrRemoveSave) {
		t.Fatal("expected flush failure")
	}
	s.flushErr = nil
	if err := c.RetrySave(context.Background(), s); err != nil || s.removeCalls != 1 || s.flushCalls != 2 {
		t.Fatalf("remove flush retry repeated removal: %v", err)
	}
}
func TestControllerRemoveResolutionErrorReadsBeforeRetry(t *testing.T) {
	token := validToken(t)
	c := NewController()
	_ = c.StageRemove("account", token)
	base := &controllerSaver{exists: true, meta: mcpdirectory.JackBindingMetadata{Token: token.Encode()}, durable: true}
	s := &readbackFailureSaver{controllerSaver: base, failRead: 2}
	if !errors.Is(c.ConfirmRemove(context.Background(), s), ErrResolve) || s.removeCalls != 1 || s.readCalls != 2 {
		t.Fatal("expected uncertain removal and failed readback")
	}
	if err := c.RetrySave(context.Background(), s); err != nil || s.removeCalls != 2 || s.readCalls != 3 {
		t.Fatalf("same-token readback did not permit retry: %v", err)
	}
}
func TestControllerAbandonPendingClearsSensitiveState(t *testing.T) {
	c, e := stagedController(t)
	s := &controllerSaver{mutationErr: errors.New("private")}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) {
		t.Fatal("expected retryable save")
	}
	kid := c.KID()
	if c.Abandon() != kid || c.KID() != "" || c.Status() != StateAbandoned || len(c.binding.Seed) != 0 || len(c.invite) != 0 || c.cfg.AccountID != "" {
		t.Fatal("abandon failed to clear session")
	}
}
func TestControllerReplaceReadErrorBeforeEnrollDoesNotSendInvite(t *testing.T) {
	c := NewController()
	in := cfg()
	in.Replace, in.Token = true, validToken(t)
	if err := c.StageEnrollment(in); err != nil {
		t.Fatal(err)
	}
	e := &fakeEnroll{admin: true}
	s := &controllerSaver{readErr: errors.New("private")}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrResolve) || e.calls != 0 || s.replaceCalls != 0 {
		t.Fatal("read error dispatched enrollment")
	}
}
func TestControllerMutationErrorsAlwaysReadBackRegardlessOfOutcome(t *testing.T) {
	for _, operation := range []string{"add", "replace"} {
		for _, outcome := range []MutationOutcome{MutationApplied, MutationNotApplied, MutationUnknown} {
			t.Run(operation+"/"+map[MutationOutcome]string{MutationApplied: "applied", MutationNotApplied: "not-applied", MutationUnknown: "unknown"}[outcome], func(t *testing.T) {
				c := NewController()
				in := cfg()
				if operation == "replace" {
					in.Replace, in.Token = true, validToken(t)
				}
				if err := c.StageEnrollment(in); err != nil {
					t.Fatal(err)
				}
				e := &fakeEnroll{admin: true}
				base := &controllerSaver{
					mutationErr: errors.New("private"), flushErr: errors.New("private"), durable: true,
				}
				if operation == "replace" {
					base.exists = true
					base.meta.Token = in.Token.Encode()
				}
				s := &reportedOutcomeSaver{controllerSaver: base, outcome: outcome, mutate: true}
				if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) {
					t.Fatal("expected flush failure after resolving applied mutation")
				}
				wantReads := 2
				if operation == "replace" {
					wantReads = 3 // initial validation, pre-mutation token check, and readback
				}
				if s.readCalls != wantReads || (operation == "add" && s.addCalls != 1) || (operation == "replace" && s.replaceCalls != 1) {
					t.Fatalf("outcome %v did not read back exactly once: reads=%d adds=%d replaces=%d", outcome, s.readCalls, s.addCalls, s.replaceCalls)
				}
				base.flushErr = nil
				if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != boolCount(operation == "add") || s.replaceCalls != boolCount(operation == "replace") || s.flushCalls != 2 || e.calls != 1 {
					t.Fatalf("retry repeated mutation or failed: %v adds=%d replaces=%d flushes=%d", err, s.addCalls, s.replaceCalls, s.flushCalls)
				}
			})
		}
	}
}

func boolCount(ok bool) int {
	if ok {
		return 1
	}
	return 0
}

func TestControllerNotAppliedNilRemainsRetryable(t *testing.T) {
	for _, operation := range []string{"add", "replace"} {
		t.Run(operation, func(t *testing.T) {
			c := NewController()
			in := cfg()
			if operation == "replace" {
				in.Replace, in.Token = true, validToken(t)
			}
			if err := c.StageEnrollment(in); err != nil {
				t.Fatal(err)
			}
			base := &controllerSaver{durable: true}
			if operation == "replace" {
				base.exists = true
				base.meta.Token = in.Token.Encode()
			}
			s := &reportedOutcomeSaver{controllerSaver: base, outcome: MutationNotApplied}
			if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, &fakeEnroll{admin: true}, s), ErrSave) {
				t.Fatal("known not-applied mutation was not left retryable")
			}
			// Only the stale-binding checks before enrollment and before the mutation read back.
			if want := boolCount(operation == "add") + 2*boolCount(operation == "replace"); s.readCalls != want {
				t.Fatalf("known not-applied mutation performed ambiguous-outcome readback: reads=%d want=%d", s.readCalls, want)
			}
			s.outcome, s.mutate = MutationApplied, true
			if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 2*boolCount(operation == "add") || s.replaceCalls != 2*boolCount(operation == "replace") || c.Status() != StateDone {
				t.Fatalf("known not-applied retry failed: %v", err)
			}
		})
	}
}

func TestControllerUnknownNilReadbackAbsentRemainsRetryable(t *testing.T) {
	c, e := stagedController(t)
	s := &unknownNilSaver{controllerSaver: &controllerSaver{durable: true}}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) || s.addCalls != 1 {
		t.Fatal("unknown nil outcome without a binding was not kept retryable")
	}
	s.mutate = true
	if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 2 || e.calls != 1 || c.Status() != StateDone {
		t.Fatalf("unknown nil retry did not safely resolve: %v", err)
	}
}

func TestControllerUnknownNilReadbackAppliedFlushOnly(t *testing.T) {
	c, e := stagedController(t)
	base := &controllerSaver{flushErr: errors.New("private"), durable: true}
	s := &unknownNilSaver{controllerSaver: base, mutate: true}
	if !errors.Is(c.Confirm(context.Background(), fakeProvider{}, e, s), ErrSave) || s.addCalls != 1 || s.flushCalls != 1 {
		t.Fatal("unknown nil mutation was not safely resolved from metadata")
	}
	base.flushErr = nil
	if err := c.RetrySave(context.Background(), s); err != nil || s.addCalls != 1 || e.calls != 1 || s.flushCalls != 2 {
		t.Fatalf("unknown nil retry repeated mutation or failed: %v", err)
	}
}
