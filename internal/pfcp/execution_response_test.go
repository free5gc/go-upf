package pfcp

import (
	"errors"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/rules"
)

func requireFailedRule(t *testing.T, failed *ie.IE, kind uint8, id uint32) {
	t.Helper()
	require.NotNil(t, failed)
	gotKind, err := failed.RuleIDType()
	require.NoError(t, err)
	require.Equal(t, kind, gotKind)
	gotID, err := failed.FailedRuleID()
	require.NoError(t, err)
	require.Equal(t, id, gotID)
}

func TestSessionModificationExecutionFailureResponse(t *testing.T) {
	for _, tc := range []struct {
		name           string
		err            error
		rollbackFailed bool
		wantCause      uint8
	}{
		{"rule failure", syscall.EINVAL, false, ie.CauseRuleCreationModificationFailure},
		{"resource exhaustion", syscall.ENOSPC, false, ie.CauseNoResourcesAvailable},
		{"device failure", syscall.ENODEV, false, ie.CauseSystemFailure},
		{"unknown backend error", errors.New("no reply"), false, ie.CauseSystemFailure},
		{"rollback failure overrides rule failure", syscall.EINVAL, true, ie.CauseSystemFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, peer := newFTEIDFixture(t, false)
			seid := upSEID(t, establish(t, s, peer, 0x1234))
			sess, err := s.dispatcher.node.Session(seid)
			require.NoError(t, err)
			original := sess.FARIDs[1].Clone()
			failures := []forwarder.RuleFailure{{
				RuleType: forwarder.RuleTypeFAR, RuleID: 1, Operation: forwarder.OpUpdate, Err: tc.err,
			}}
			if tc.rollbackFailed {
				failures = append(failures, forwarder.RuleFailure{
					RuleType: forwarder.RuleTypeQER, RuleID: 9, Operation: forwarder.OpRollback, Err: syscall.EIO,
				})
			}
			sess.datapath = &transactionDatapath{apply: func(*rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
				return nil, &forwarder.ExecutionError{Failures: failures}
			}}
			rsp := modify(t, s, peer, seid, 2, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))
			requireCause(t, tc.wantCause, rsp.Cause)
			if tc.wantCause == ie.CauseRuleCreationModificationFailure {
				requireFailedRule(t, rsp.FailedRuleID, ie.RuleIDTypeFAR, 1)
			} else {
				require.Nil(t, rsp.FailedRuleID)
			}
			require.Equal(t, original, *sess.FARIDs[1], "rejected request must not publish candidate state")
		})
	}
}

func TestSessionEstablishmentResourceFailureIdentifiesRule(t *testing.T) {
	s, d, peer := newFTEIDFixture(t, false)
	s.dispatcher.node.newDatapath = func(uint64) forwarder.SessionDatapath {
		return &transactionDatapath{SessionDatapath: d, apply: func(*rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
			return nil, &forwarder.ExecutionError{Failures: []forwarder.RuleFailure{{
				RuleType: forwarder.RuleTypeFAR, RuleID: 1, Operation: forwarder.OpCreate, Err: syscall.ENOMEM,
			}}}
		}}
	}
	rsp := establish(t, s, peer, 0x1234)
	requireCause(t, ie.CauseNoResourcesAvailable, rsp.Cause)
	requireFailedRule(t, rsp.FailedRuleID, ie.RuleIDTypeFAR, 1)
	require.Nil(t, rsp.UPFSEID)
}

func TestSessionModificationValidationIdentifiesRule(t *testing.T) {
	s, _, peer := newFTEIDFixture(t, false)
	seid := upSEID(t, establish(t, s, peer, 0x1234, uplinkPDR(1, chooseFTEID(0))))
	for seq, tc := range []struct {
		rule *ie.IE
		kind uint8
		id   uint32
	}{
		{ie.NewUpdateFAR(ie.NewFARID(999), ie.NewApplyAction(1)), ie.RuleIDTypeFAR, 999},
		{ie.NewRemoveQER(ie.NewQERID(99)), ie.RuleIDTypeQER, 99},
		{ie.NewUpdatePDR(ie.NewPDRID(23)), ie.RuleIDTypePDR, 23},
		{ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewFARID(999)), ie.RuleIDTypePDR, 1},
		{ie.NewRemoveFAR(ie.NewFARID(1)), ie.RuleIDTypeFAR, 1},
	} {
		rsp := modify(t, s, peer, seid, uint32(seq+2), tc.rule)
		requireCause(t, ie.CauseRuleCreationModificationFailure, rsp.Cause)
		requireFailedRule(t, rsp.FailedRuleID, tc.kind, tc.id)
	}
}

func TestFirstInvalidPDRReference(t *testing.T) {
	unknown := uint32(999)
	_, err := newRuleStateTestSession().ValidateRuleState(&rules.RuleChangeSet{
		CreatePDRs: []rules.PDRConfig{{PDRID: 23, FARID: &unknown}, {PDRID: 12, FARID: &unknown}},
	})
	require.ErrorIs(t, err, ErrRuleCreationModificationFailed)
	cause, ies := ruleErrorResponse(err)
	require.Equal(t, ie.CauseRuleCreationModificationFailure, cause)
	require.Len(t, ies, 1)
	requireFailedRule(t, ies[0], ie.RuleIDTypePDR, 23)
}

func TestReportReadFailureCause(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want uint8
	}{
		{syscall.ENOENT, ie.CauseSystemFailure},
		{errors.New("empty report"), ie.CauseSystemFailure},
		{syscall.ENOBUFS, ie.CauseNoResourcesAvailable},
	} {
		cause, ies := ruleErrorResponse(&forwarder.ExecutionError{Failures: []forwarder.RuleFailure{{
			RuleType: forwarder.RuleTypeURR, RuleID: 3, Operation: forwarder.OpQuery, Err: tc.err,
		}}})
		require.Equal(t, tc.want, cause)
		require.Empty(t, ies)
	}
}

func TestExecutionFailureMapsEveryFailedRuleIDType(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ruleType forwarder.RuleType
		wantType uint8
	}{
		{name: "PDR", ruleType: forwarder.RuleTypePDR, wantType: ie.RuleIDTypePDR},
		{name: "FAR", ruleType: forwarder.RuleTypeFAR, wantType: ie.RuleIDTypeFAR},
		{name: "QER", ruleType: forwarder.RuleTypeQER, wantType: ie.RuleIDTypeQER},
		{name: "URR", ruleType: forwarder.RuleTypeURR, wantType: ie.RuleIDTypeURR},
		{name: "BAR", ruleType: forwarder.RuleTypeBAR, wantType: ie.RuleIDTypeBAR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executionErr := &forwarder.ExecutionError{Failures: []forwarder.RuleFailure{{
				RuleType: tc.ruleType, RuleID: 17, Operation: forwarder.OpUpdate, Err: syscall.EINVAL,
			}}}
			cause, additionalIEs := ruleErrorResponse(executionErr)
			require.Equal(t, ie.CauseRuleCreationModificationFailure, cause)
			require.Len(t, additionalIEs, 1)
			requireFailedRule(t, additionalIEs[0], tc.wantType, 17)
		})
	}
}
