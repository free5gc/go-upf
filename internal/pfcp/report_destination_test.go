package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/report"
)

func TestSessionReportDestination(t *testing.T) {
	s, _, peer := newFTEIDFixture(t, false)
	node := s.dispatcher.node
	node.EstablishAssociation("127.0.0.9", peer.LocalAddr())
	// TS 29.244 V17.10.0 §§4.2.2, 4.3.2: the session destination can differ
	// from both the Node ID and the request source. Requests go to port 8805.
	req := message.NewSessionEstablishmentRequest(0, 0, 0, 1, 0,
		ie.NewNodeID("127.0.0.9", "", ""), ie.NewFSEID(100, net.ParseIP("127.0.0.2"), nil),
		ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(0, 1, 0), ie.NewReportingTriggers(0, 0, 0)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2)), uplinkPDR(1, cpFTEID(10)))
	rsp := exchangePeerGuardRequest(t, s, peer, req).(*message.SessionEstablishmentResponse)
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	seid := upSEID(t, rsp)
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	check := func(ip string, id uint64) {
		t.Helper()
		transport.req = nil
		d.ServeReport(&report.SessReport{SEID: seid, Reports: []report.Report{
			report.DLDReport{PDRID: 1, Action: report.APPLY_ACT_NOCP},
		}})
		require.NotNil(t, transport.req)
		require.Equal(t, ip+":8805", transport.reqAddr.String())
		require.Equal(t, id, transport.req.SEID())
		require.NotNil(t, transport.req.(*sessionReportRequest).DownlinkDataReport)
	}
	check("127.0.0.2", 100)
	bad := modify(t, s, peer, seid, 2, ie.NewFSEID(101, nil, nil))
	requireCause(t, ie.CauseMandatoryIEIncorrect, bad.Cause)
	offender, err := bad.OffendingIE.OffendingIE()
	require.NoError(t, err)
	require.Equal(t, ie.FSEID, offender)
	check("127.0.0.2", 100)
	old, oldAddr := transport.req, transport.reqAddr
	changed := modify(t, s, peer, seid, 3, ie.NewFSEID(102, net.ParseIP("127.0.0.4"), nil))
	requireCause(t, ie.CauseRequestAccepted, changed.Cause)
	require.Equal(t, uint64(102), changed.SEID())
	late := message.NewSessionReportResponse(0, 0, 0, 0, 0, ie.NewCause(ie.CauseSessionContextNotFound))
	d.handleSessionReportResponse(late, oldAddr, old)
	check("127.0.0.4", 102)
	d.ServeReport(&report.SessReport{SEID: seid, Reports: []report.Report{report.USAReport{URRID: 1}}})
	require.Len(t, transport.req.(*sessionReportRequest).UsageReport, 1)
	require.Equal(t, "127.0.0.4:8805", transport.reqAddr.String())
	require.Equal(t, uint64(102), transport.req.SEID())
}
