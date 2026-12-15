package forwarder

import (
	"errors"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecutionErrorPreservesPrimaryAndRollbackFailures(t *testing.T) {
	executionErr := newExecutionError(OpUpdate, RuleTypeQER, 9, syscall.EINVAL)
	executionErr.appendRollback([]RuleFailure{{
		RuleType: RuleTypeFAR, RuleID: 2, Operation: OpRollback,
		Err: syscall.EIO,
	}})

	failure, ok := executionErr.FirstFailure()
	require.True(t, ok)
	require.Equal(t, OpUpdate, failure.Operation)
	require.Equal(t, RuleTypeQER, failure.RuleType)
	require.Equal(t, uint32(9), failure.RuleID)
	require.True(t, executionErr.HasRollbackFailure())
	require.True(t, errors.Is(executionErr, syscall.EINVAL))
	require.True(t, errors.Is(executionErr, syscall.EIO))
	require.Contains(t, executionErr.Error(), "Update QER[0x9]")
	require.Contains(t, executionErr.Error(), "Rollback FAR[0x2]")
}
