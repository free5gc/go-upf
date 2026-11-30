package pfcp

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TS 29.244 clause 8.2.7: Gate Status values 2 and 3 shall be interpreted as 1.
func TestParseQERGateStatusSpareValuesAreClosed(t *testing.T) {
	for _, v := range []uint8{2, 3} {
		qer, err := parseCreateQER(ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(v, v)))
		require.NoError(t, err)
		require.NotNil(t, qer.GateStatus)
		require.Equal(t, ie.GateStatusClosed, qer.GateStatus.Uplink)
		require.Equal(t, ie.GateStatusClosed, qer.GateStatus.Downlink)
	}
	qer, err := parseCreateQER(ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(ie.GateStatusOpen, 3)))
	require.NoError(t, err)
	require.Equal(t, ie.GateStatusOpen, qer.GateStatus.Uplink)
	require.Equal(t, ie.GateStatusClosed, qer.GateStatus.Downlink)
}

// TS 29.244 clause 7.6.8: semantically incorrect optional IEs are treated as
// not present instead of rejecting the whole request.
func TestParseIgnoresIncorrectOptionalIEs(t *testing.T) {
	qer, err := parseUpdateQER(ie.NewUpdateQER(
		ie.NewQERID(1),
		ie.New(ie.MBR, []byte{1}),
		ie.New(ie.GBR, []byte{1}),
		ie.NewQFI(0),
	))
	require.NoError(t, err)
	require.Nil(t, qer.MBR)
	require.Nil(t, qer.GBR)
	require.Nil(t, qer.QFI)

	// Spare bits of QFI are masked instead of rejected.
	qer, err = parseUpdateQER(ie.NewUpdateQER(ie.NewQERID(1), ie.New(ie.QFI, []byte{0xc9})))
	require.NoError(t, err)
	require.NotNil(t, qer.QFI)
	require.Equal(t, uint8(9), *qer.QFI)

	pdr, err := parseUpdatePDR(ie.NewUpdatePDR(
		ie.NewPDRID(1),
		ie.New(ie.QERID, []byte{1}),
		ie.New(ie.URRID, []byte{1}),
		ie.NewURRID(7),
	))
	require.NoError(t, err)
	require.Nil(t, pdr.QERIDs)
	require.Equal(t, []uint32{7}, pdr.URRIDs)

	result, err := (&Session{}).ParseModificationChanges(&message.SessionModificationRequest{
		UpdateQER: []*ie.IE{ie.NewUpdateQER(ie.NewQERID(1), ie.New(ie.MBR, []byte{1}))},
	})
	require.NoError(t, err)
	require.Len(t, result.UpdateQERs, 1)
}

// TS 29.244 clause 7.2.3.2: Mandatory IE missing/incorrect carries the
// Offending IE type.
func TestRuleParseErrorsCarryOffendingIE(t *testing.T) {
	tests := []struct {
		name      string
		req       *message.SessionModificationRequest
		cause     uint8
		offending uint16
	}{
		{
			"missing Gate Status",
			&message.SessionModificationRequest{CreateQER: []*ie.IE{ie.NewCreateQER(ie.NewQERID(1))}},
			ie.CauseMandatoryIEMissing, ie.GateStatus,
		},
		{
			"missing Apply Action",
			&message.SessionModificationRequest{CreateFAR: []*ie.IE{ie.NewCreateFAR(ie.NewFARID(1))}},
			ie.CauseMandatoryIEMissing, ie.ApplyAction,
		},
		{
			"missing PDI Source Interface",
			&message.SessionModificationRequest{
				CreatePDR: []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI())},
			},
			ie.CauseMandatoryIEMissing, ie.SourceInterface,
		},
		{
			"incorrect Precedence",
			&message.SessionModificationRequest{
				CreatePDR: []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(1), ie.New(ie.Precedence, []byte{1}))},
			},
			ie.CauseMandatoryIEIncorrect, ie.Precedence,
		},
		{
			"PERIO without Measurement Period",
			&message.SessionModificationRequest{
				CreateURR: []*ie.IE{ie.NewCreateURR(
					ie.NewURRID(1), ie.NewMeasurementMethod(0, 1, 0), ie.NewReportingTriggers(0x01, 0, 0),
				)},
			},
			ie.CauseConditionalIEMissing, ie.MeasurementPeriod,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := (&Session{}).ParseModificationChanges(tt.req)
			require.Error(t, err)
			cause, ies := ruleErrorResponse(err)
			require.Equal(t, tt.cause, cause)
			require.Len(t, ies, 1)
			offending, err := ies[0].OffendingIE()
			require.NoError(t, err)
			require.Equal(t, tt.offending, offending)
		})
	}
}
