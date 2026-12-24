package pfcp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
)

// releaseDatapath takes the stored packets of a PDR, as the forwarder does for a FAR that does not buffer.
type releaseDatapath struct {
	forwarder.SessionDatapath
	session  *Session
	farIDs   []uint32
	released [][]byte
}

func (d *releaseDatapath) ReleaseBuffered(farID uint32, pdrID uint16) {
	d.farIDs = append(d.farIDs, farID)
	for {
		pkt, ok := d.session.Pop(pdrID)
		if !ok {
			return
		}
		d.released = append(d.released, pkt)
	}
}

// The kernel reports a packet with the action of its FAR at that time. The event loop may serve the report after a
// modification that stops the buffering: the packet must then not wait in the queue.
func TestServeReportOfLateBufferedPacket(t *testing.T) {
	const buffering = report.APPLY_ACT_BUFF | report.APPLY_ACT_NOCP
	for _, tc := range []struct {
		name     string
		pdrID    uint16
		action   uint16
		released bool
		stored   int
		reported bool
	}{
		{name: "still buffering", pdrID: 3, action: buffering, stored: 1, reported: true},
		{name: "now forwarding", pdrID: 3, action: report.APPLY_ACT_FORW, released: true},
		{name: "now dropping", pdrID: 3, action: report.APPLY_ACT_DROP, released: true},
		{name: "removed PDR", pdrID: 5, action: buffering},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := NewLocalNode("upf.example.com", time.Time{}, forwarder.Empty{},
				logger.PfcpLog.WithField("test", t.Name()))
			a := node.EstablishAssociation("127.0.0.1", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805})
			s := node.CreateSession(a, 100)
			// PDR 3 is on FAR 4, not on FAR 2, which buffers.
			source, current := uint32(2), uint32(4)
			sourceAction, action := uint16(buffering), tc.action
			s.PDRIDs[3] = &rules.PDRConfig{PDRID: 3, FARID: &current}
			s.FARIDs[source] = &rules.FARConfig{FARID: source, ApplyAction: &sourceAction}
			s.FARIDs[current] = &rules.FARConfig{FARID: current, ApplyAction: &action}
			datapath := &releaseDatapath{session: s}
			s.datapath = datapath
			transport := &messageTransportMock{}
			pkt := []byte{0x45, 1, 2}

			newDispatcher(node, transport, node.log).ServeReport(&report.SessReport{
				SEID:    s.LocalID,
				Reports: []report.Report{report.DLDReport{PDRID: tc.pdrID, Action: buffering, BufPkt: pkt}},
			})

			require.Equal(t, tc.stored, s.Len(tc.pdrID))
			if tc.released {
				require.Equal(t, []uint32{current}, datapath.farIDs)
				require.Equal(t, [][]byte{pkt}, datapath.released)
			} else {
				require.Empty(t, datapath.farIDs)
			}
			require.Equal(t, tc.reported, transport.req != nil, "Downlink Data Report")
		})
	}
}
