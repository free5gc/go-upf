package forwarder_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/pfcp"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
)

// bufHandler holds the packets that a FAR buffered, by SEID and PDR ID.
type bufHandler struct {
	pkts map[uint64]map[uint16][][]byte
}

func (h *bufHandler) NotifySessReport(report.SessReport) {}

func (h *bufHandler) PopBufPkt(lSeid uint64, pdrid uint16) ([]byte, bool) {
	q := h.pkts[lSeid][pdrid]
	if len(q) == 0 {
		return nil, false
	}
	h.pkts[lSeid][pdrid] = q[1:]
	return q[0], true
}

func ruleChanges(t *testing.T, lSeid uint64, req *message.SessionModificationRequest) *rules.RuleChangeSet {
	changes, err := (&pfcp.Session{LocalID: lSeid}).ParseModificationChanges(req)
	require.NoError(t, err)
	return changes
}

// An update that stops a FAR buffering forwards or drops, by its new action,
// the packets that the FAR buffered, with the forwarding parameters that it
// gives the FAR (TS 29.244 clause 5.2.4.2).
func TestGtp5g_UpdateFARReleasesBufferedPackets(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testing in short mode")
	}

	var wg sync.WaitGroup
	g, err := forwarder.OpenGtp5g(&wg, "127.0.0.98:2152", 1400, "upfbuftest")
	require.NoError(t, err)
	defer g.Close()
	h := &bufHandler{pkts: make(map[uint64]map[uint16][][]byte)}
	g.HandleReport(h)

	// The gNB's end of the tunnel.
	an, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.99"), Port: 2152})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, an.Close())
	}()

	payload := []byte{0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 45, 0, 1, 60, 60, 0, 9}
	tunnel := ie.NewUpdateForwardingParameters(
		ie.NewDestinationInterface(ie.DstInterfaceAccess),
		ie.NewOuterHeaderCreation(0x0100, 0x77, "127.0.0.99", "", 0, 0, 0),
	)

	// establish creates a session whose downlink FAR 2 buffers (BUFF, NOCP),
	// with one packet in the buffer of its PDR 3.
	establish := func(t *testing.T, lSeid uint64) forwarder.SessionDatapath {
		h.pkts[lSeid] = map[uint16][][]byte{3: {payload}}
		handle := forwarder.NewSessionDatapath(g, lSeid)
		req := &message.SessionModificationRequest{}
		req.CreateFAR = append(req.CreateFAR, ie.NewCreateFAR(
			ie.NewFARID(2),
			ie.NewApplyAction(0x0c),
		))
		req.CreatePDR = append(req.CreatePDR, ie.NewCreatePDR(
			ie.NewPDRID(3),
			ie.NewPrecedence(255),
			ie.NewPDI(
				ie.NewSourceInterface(ie.SrcInterfaceCore),
				ie.NewUEIPAddress(0x02, fmt.Sprintf("60.60.0.%d", lSeid), "", 0, 0),
			),
			ie.NewFARID(2),
		))
		_, err := handle.Establish(ruleChanges(t, lSeid, req))
		require.NoError(t, err)
		return handle
	}

	// forwarded reports whether the buffered packet reaches the gNB, as a G-PDU
	// of the tunnel's TEID, within wait.
	forwarded := func(t *testing.T, wait time.Duration) bool {
		require.NoError(t, an.SetReadDeadline(time.Now().Add(wait)))
		b := make([]byte, 2048)
		n, _, err := an.ReadFromUDP(b)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return false
		}
		require.NoError(t, err)
		require.Greater(t, n, 8+len(payload))
		require.Equal(t, byte(0xff), b[1])
		require.Equal(t, uint32(0x77), binary.BigEndian.Uint32(b[4:8]))
		require.Equal(t, payload, b[n-len(payload):n])
		return true
	}

	cases := []struct {
		name      string
		updateFAR []*ie.IE
		forwarded bool
		left      int
	}{
		{
			name:      "forward",
			updateFAR: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02), tunnel)},
			forwarded: true,
		},
		{
			name: "forward, with the tunnel in an earlier Update FAR",
			updateFAR: []*ie.IE{
				ie.NewUpdateFAR(ie.NewFARID(2), tunnel),
				ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02)),
			},
			forwarded: true,
		},
		{
			name:      "drop",
			updateFAR: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x01))},
		},
		{
			name:      "keep buffering",
			updateFAR: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x0c), tunnel)},
			left:      1,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lSeid := uint64(i + 1)
			handle := establish(t, lSeid)
			req := &message.SessionModificationRequest{UpdateFAR: tc.updateFAR}
			_, err := handle.Modify(ruleChanges(t, lSeid, req))
			require.NoError(t, err)
			wait := 100 * time.Millisecond
			if tc.forwarded {
				wait = 2 * time.Second
			}
			require.Equal(t, tc.forwarded, forwarded(t, wait))
			require.Len(t, h.pkts[lSeid][3], tc.left)
		})
	}

	// A transaction that fails after the update of the FAR restores the FAR and
	// keeps its packets in the buffer.
	t.Run("rolled back", func(t *testing.T) {
		lSeid := uint64(len(cases) + 1)
		handle := establish(t, lSeid)
		req := &message.SessionModificationRequest{}
		req.CreateFAR = append(req.CreateFAR, ie.NewCreateFAR(ie.NewFARID(4), ie.NewApplyAction(0x02)))
		_, err := handle.Modify(ruleChanges(t, lSeid, req))
		require.NoError(t, err)
		// FAR 4 leaves the datapath behind the handle, so that its update fails.
		req = &message.SessionModificationRequest{}
		req.RemoveFAR = append(req.RemoveFAR, ie.NewRemoveFAR(ie.NewFARID(4)))
		_, err = forwarder.NewSessionDatapath(g, lSeid).Cleanup(ruleChanges(t, lSeid, req))
		require.NoError(t, err)

		req = &message.SessionModificationRequest{}
		req.UpdateFAR = append(req.UpdateFAR,
			ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02), tunnel),
			ie.NewUpdateFAR(ie.NewFARID(4), ie.NewApplyAction(0x02)),
		)
		_, err = handle.Modify(ruleChanges(t, lSeid, req))
		require.Error(t, err)
		require.False(t, forwarded(t, 100*time.Millisecond))
		require.Len(t, h.pkts[lSeid][3], 1)

		req = &message.SessionModificationRequest{}
		req.UpdateFAR = append(req.UpdateFAR, ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02), tunnel))
		_, err = handle.Modify(ruleChanges(t, lSeid, req))
		require.NoError(t, err)
		require.True(t, forwarded(t, 2*time.Second))
		require.Empty(t, h.pkts[lSeid][3])
	})
}
