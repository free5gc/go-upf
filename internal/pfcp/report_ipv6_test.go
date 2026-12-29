package pfcp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TS 29.244 V17.10.0 §§4.3.1 and 6.4: retransmissions keep the original
// message and UDP endpoints, and the response must match the transaction.
func TestIPv6ReportTransaction(t *testing.T) {
	s, _, _ := newFTEIDFixture(t, false)
	peer, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	require.NoError(t, err)
	defer func() { require.NoError(t, peer.Close()) }()
	s.cfg.Pfcp.MaxRetrans = 1
	req := message.NewSessionReportRequest(0, 0, 42, 0, 0,
		ie.NewReportType(0, 0, 0, 1), ie.NewDownlinkDataReport(ie.NewPDRID(1)))
	require.NoError(t, s.sendReqTo(req, peer.LocalAddr()))
	read := func() ([]byte, *net.UDPAddr) {
		t.Helper()
		b := make([]byte, 2048)
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
		n, addr, readErr := peer.ReadFromUDP(b)
		require.NoError(t, readErr)
		return b[:n], addr
	}
	first, addr := read()
	require.Len(t, s.txTrans, 1)
	for _, tx := range s.txTrans {
		require.True(t, tx.timer.Stop())
		tx.handleTimeout()
		again, src := read()
		require.Equal(t, first, again)
		require.Equal(t, addr, src)
		rsp := message.NewSessionReportResponse(0, 0, 1, req.Sequence(), 0, ie.NewCause(ie.CauseRequestAccepted))
		b := make([]byte, rsp.MarshalLen())
		require.NoError(t, rsp.MarshalTo(b))
		_, err = peer.WriteToUDP(b, addr)
		require.NoError(t, err)
		select {
		case pkt := <-s.rcvCh:
			require.Equal(t, peer.LocalAddr(), pkt.RemoteAddr)
			require.Equal(t, b, pkt.Buf)
		case <-time.After(time.Second):
			t.Fatal("IPv6 response did not reach the PFCP loop")
		}
	}
}
