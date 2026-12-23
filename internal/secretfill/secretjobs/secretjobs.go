// Package secretjobs puts secret values into the commands of SSH jobs.
package secretjobs

import (
	"context"
	"io"

	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/remote"
	"github.com/PHPCraftdream/ssjack/internal/secretfill"
)

// Source returns the values that jobs of one SSH profile may use, by key.
type Source func(profile string) (map[string][]byte, error)

func fill(source Source, profile, command string) (string, *outputguard.Snapshot, error) {
	values, err := source(profile)
	if err != nil {
		return "", nil, remote.ErrAdmission
	}
	filler := secretfill.New(values)
	defer filler.Close()
	filled := filler.Text(command)
	guard, err := filler.Guard()
	if err != nil {
		return "", nil, remote.ErrAdmission
	}
	return filled, guard, nil
}

// Runner fills the command right before it runs. The output mask of the caller
// has to know the values already.
func Runner(next remote.Runner, source Source) remote.Runner {
	if next == nil || source == nil {
		return next
	}
	return func(ctx context.Context, target, command string, stdout, stderr io.Writer) (int, error) {
		filled, _, err := fill(source, target, command)
		if err != nil {
			return -1, err
		}
		return next(ctx, target, filled, stdout, stderr)
	}
}

// Admission fills the command when a job is admitted and masks the inserted
// values in its output, unless the owner has switched masking off.
func Admission(next remote.AdmissionProvider, source Source, mask bool) remote.AdmissionProvider {
	if source == nil {
		return next
	}
	return func(ctx context.Context, target, command string) (remote.AdmittedOperation, error) {
		filled, inserted, err := fill(source, target, command)
		if err != nil {
			return remote.AdmittedOperation{}, err
		}
		operation, err := next(ctx, target, command)
		if err != nil || filled == command {
			return operation, err
		}
		if mask {
			if operation.Guard, err = outputguard.Union(operation.Guard, inserted); err != nil {
				return remote.AdmittedOperation{}, remote.ErrAdmission
			}
		}
		run := operation.Runner
		operation.Runner = func(ctx context.Context, target, _ string, stdout, stderr io.Writer) (int, error) {
			return run(ctx, target, filled, stdout, stderr)
		}
		return operation, nil
	}
}
