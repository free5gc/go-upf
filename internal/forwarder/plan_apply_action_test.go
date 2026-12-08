package forwarder

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-upf/internal/report"
)

func TestExecuteApplyActionsSurfacesFailure(t *testing.T) {
	action := report.ApplyAction{Flags: report.APPLY_ACT_FORW}
	failure := errors.New("injected apply-action failure")
	called := 0

	err := executeApplyActions(0x1234, []*farPlan{
		{FARID: 1},
		{FARID: 2, ApplyAction: &action},
		{FARID: 3, ApplyAction: &action},
	}, func(seid uint64, farID int, got report.ApplyAction) error {
		called++
		require.Equal(t, uint64(0x1234), seid)
		require.Equal(t, 2, farID)
		require.Equal(t, action, got)
		return failure
	})

	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "ApplyAction FAR[0x2]")
	require.Equal(t, 1, called, "the transaction must stop at the first side-effect failure")
}

func TestExecuteApplyActionsSucceedsWithoutActions(t *testing.T) {
	err := executeApplyActions(1, []*farPlan{{FARID: 1}}, func(uint64, int, report.ApplyAction) error {
		t.Fatal("apply must not be called without an ApplyAction")
		return nil
	})
	require.NoError(t, err)
}
