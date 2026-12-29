package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/rules"
)

// TS 29.244 V17.10.0 §5.2.4.1: a BAR can be associated in the same request.
func TestFARBARReferences(t *testing.T) {
	s := newRuleStateTestSession()
	far := rules.FARConfig{FARID: 2, BARID: statePtr(uint8(7))}
	create := &rules.RuleChangeSet{CreateFARs: []rules.FARConfig{far}}
	_, err := s.ValidateRuleState(create)
	require.ErrorIs(t, err, ErrRuleCreationModificationFailed)
	create.CreateBARs = []rules.BARConfig{{BARID: 7}}
	commitChanges(t, s, create)

	_, err = s.ValidateRuleState(&rules.RuleChangeSet{
		RemoveBARs: []uint8{7}, RemoveFARs: []uint32{2},
		UpdateFARs: []rules.FARPatch{{FARID: 1, BARID: far.BARID}},
	})
	require.ErrorIs(t, err, ErrRuleCreationModificationFailed)

	commitChanges(t, s, &rules.RuleChangeSet{UpdateFARs: []rules.FARPatch{{FARID: 1, BARID: far.BARID}}})
	_, err = s.ValidateRuleState(&rules.RuleChangeSet{RemoveBARs: []uint8{7}, RemoveFARs: []uint32{2}})
	require.ErrorIs(t, err, ErrRuleCreationModificationFailed)
	commitChanges(t, s, &rules.RuleChangeSet{
		RemoveBARs: []uint8{7}, RemoveFARs: []uint32{2},
		CreateBARs: []rules.BARConfig{{BARID: 8}},
		UpdateFARs: []rules.FARPatch{{FARID: 1, BARID: statePtr(uint8(8))}},
	})
	require.Equal(t, uint8(8), *s.FARIDs[1].BARID)
	require.NotContains(t, s.BARIDs, uint8(7))
}

// TS 29.244 V17.10.0, Tables 7.5.3.1-1, 7.5.5.1-1 and 8.2.80-1:
// identify the failed FAR for a missing reference and the BAR for a failed removal.
func TestFARBARMissingResponse(t *testing.T) {
	check := func(t *testing.T, cause, failed, offending *ie.IE) {
		t.Helper()
		code, err := cause.Cause()
		require.NoError(t, err)
		require.Equal(t, ie.CauseRuleCreationModificationFailure, code)
		require.Nil(t, offending)
		require.NotNil(t, failed)
		typ, err := failed.RuleIDType()
		require.NoError(t, err)
		require.Equal(t, ie.RuleIDTypeFAR, typ)
		id, err := failed.FailedRuleID()
		require.NoError(t, err)
		require.Equal(t, uint32(42), id)
	}
	t.Run("create", func(t *testing.T) {
		s, d, owner, peer := newPeerGuardFixture(t, "127.0.0.2")
		req := message.NewSessionEstablishmentRequest(0, 0, 0, 1, 0,
			ie.NewNodeID("127.0.0.2", "", ""), ie.NewFSEID(123, net.ParseIP("127.0.0.2"), nil),
			ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
				ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore)), ie.NewFARID(42)),
			ie.NewCreateFAR(ie.NewFARID(42), ie.NewApplyAction(4), ie.NewBARID(7)))
		rsp := exchangePeerGuardRequest(t, s, peer, req).(*message.SessionEstablishmentResponse)
		require.NotNil(t, rsp.NodeID)
		check(t, rsp.Cause, rsp.FailedRuleID, rsp.OffendingIE)
		require.Empty(t, owner.sessionIDs)
		require.Zero(t, d.establishments)

		req.SetSequenceNumber(2)
		req.CreateBAR = ie.NewCreateBAR(ie.NewBARID(7))
		rsp = exchangePeerGuardRequest(t, s, peer, req).(*message.SessionEstablishmentResponse)
		code, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, ie.CauseRequestAccepted, code)
		require.NotNil(t, rsp.UPFSEID)
		require.Nil(t, rsp.FailedRuleID)
		require.Equal(t, 1, d.establishments)
	})
	t.Run("update", func(t *testing.T) {
		s, _, owner, peer := newPeerGuardFixture(t, "127.0.0.2")
		d := &authorizationDriver{}
		s.dispatcher.node.newDatapath = func(uint64) forwarder.SessionDatapath { return d }
		sess := s.dispatcher.node.CreateSession(owner, 123)
		sess.BARIDs[3] = &rules.BARConfig{BARID: 3}
		sess.FARIDs[42] = &rules.FARConfig{FARID: 42, BARID: statePtr(uint8(3))}
		req := message.NewSessionModificationRequest(0, 0, sess.LocalID, 1, 0,
			ie.NewUpdateFAR(ie.NewFARID(42), ie.NewBARID(7)))
		rsp := exchangePeerGuardRequest(t, s, peer, req).(*message.SessionModificationResponse)
		check(t, rsp.Cause, rsp.FailedRuleID, rsp.OffendingIE)
		require.Equal(t, uint8(3), *sess.FARIDs[42].BARID)

		req = message.NewSessionModificationRequest(0, 0, sess.LocalID, 2, 0, ie.NewRemoveBAR(ie.NewBARID(3)))
		rsp = exchangePeerGuardRequest(t, s, peer, req).(*message.SessionModificationResponse)
		code, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, ie.CauseRuleCreationModificationFailure, code)
		require.NotNil(t, rsp.FailedRuleID)
		require.Equal(t, []byte{ie.RuleIDTypeBAR, 3}, rsp.FailedRuleID.Payload)
		require.Contains(t, sess.BARIDs, uint8(3))
		require.Empty(t, d.modifications)
	})
}
