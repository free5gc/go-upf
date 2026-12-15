package forwarder

import (
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/khirono/go-genl"
	"github.com/khirono/go-nl"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-gtp5gnl"
	"github.com/free5gc/go-upf/internal/forwarder/buffnetlink"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
)

// Use the real executor and netlink decoder. GET_FAR returns the action
// installed by the update, just as the kernel does.
type planNetlinkConn struct {
	*urrNetlinkConn
	commands []byte
	replies  map[byte]nl.AttrList
	failures map[int]error
}

const testFamilyID = 32

func (c *planNetlinkConn) Writev(v []syscall.Iovec) (int, error) {
	cmd := *v[1].Base
	c.commands = append(c.commands, cmd)
	if err := c.failures[len(c.commands)]; err != nil {
		return 0, err
	}
	if attrs, ok := c.replies[cmd]; ok {
		const header = syscall.SizeofNlMsghdr + genl.SizeofHeader
		b := make([]byte, header+attrs.Len())
		binary.NativeEndian.PutUint32(b, uint32(len(b)))
		binary.NativeEndian.PutUint16(b[4:], testFamilyID)
		binary.NativeEndian.PutUint32(b[8:], uint32(c.seq))
		binary.NativeEndian.PutUint32(b[12:], 1)
		b[syscall.SizeofNlMsghdr] = cmd
		if _, err := attrs.Encode(b[header:]); err != nil {
			return 0, err
		}
		if _, err := c.Write(b); err != nil {
			return 0, err
		}
	}
	return c.urrNetlinkConn.Writev(v)
}

type packetQueue struct{ packets int }

func (*packetQueue) NotifySessReport(report.SessReport) {}

func (q *packetQueue) PopBufPkt(seid uint64, id uint16) ([]byte, bool) {
	if seid != 42 || id != 9 || q.packets == 0 {
		return nil, false
	}
	q.packets--
	return []byte{1}, true
}

func newPlanFixture(t *testing.T) (SessionDatapath, *planNetlinkConn, *packetQueue) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	conn := &planNetlinkConn{
		urrNetlinkConn: &urrNetlinkConn{t: t, fds: fds},
		replies:        make(map[byte]nl.AttrList),
		failures:       make(map[int]error),
	}
	t.Cleanup(conn.Close)
	mux, err := nl.NewMux()
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- mux.Serve() }()
	t.Cleanup(func() { mux.Close(); require.NoError(t, <-done) })
	q := &packetQueue{packets: 2}
	g := &Gtp5g{
		bsnl:   &buffnetlink.Server{},
		link:   &Gtp5gLink{link: &gtp5gnl.Link{Index: 1}},
		client: &gtp5gnl.Client{ID: testFamilyID, Client: nl.NewClient(conn, mux)},
		log:    logger.FwderLog,
	}
	g.bsnl.Handle(q)
	s := NewSessionDatapath(g, 42)
	buff, far := uint16(report.APPLY_ACT_BUFF), uint32(1)
	_, err = s.Establish(&rules.RuleChangeSet{
		SEID:       42,
		CreateFARs: []rules.FARConfig{{FARID: 1, ApplyAction: &buff}, {FARID: 2, ApplyAction: &buff}},
		CreatePDRs: []rules.PDRConfig{{PDRID: 9, FARID: &far}},
		CreateURRs: []rules.URRConfig{{URRID: 3}},
	})
	require.NoError(t, err)
	conn.commands = nil
	return s, conn, q
}

func TestModificationStopsBeforeDrainingOnFailure(t *testing.T) {
	drop := uint16(report.APPLY_ACT_DROP)
	for _, tc := range []struct {
		name     string
		failAt   int
		op       OpType
		id       uint32
		commands []byte
	}{
		{"update", 1, OpUpdate, 1, []byte{gtp5gnl.CMD_ADD_FAR}},
		{"remove and rollback", 2, OpRemove, 2, []byte{
			gtp5gnl.CMD_ADD_FAR, gtp5gnl.CMD_DEL_FAR, gtp5gnl.CMD_DEL_FAR, gtp5gnl.CMD_ADD_FAR,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, q := newPlanFixture(t)
			c.failAt = c.seq + tc.failAt
			c.failures[4] = syscall.EIO
			result, err := s.Modify(&rules.RuleChangeSet{
				SEID:       42,
				UpdateFARs: []rules.FARPatch{{FARID: 1, ApplyAction: &drop}},
				RemoveFARs: []uint32{2},
			})
			require.Nil(t, result)
			var failure *ExecutionError
			require.ErrorAs(t, err, &failure)
			first, ok := failure.FirstFailure()
			require.True(t, ok)
			require.Equal(t, tc.op, first.Operation)
			require.Equal(t, tc.id, first.RuleID)
			require.ErrorIs(t, first.Err, syscall.EINVAL)
			require.Equal(t, tc.op == OpRemove, failure.HasRollbackFailure())
			require.Equal(t, tc.commands, c.commands)
			require.Equal(t, 2, q.packets)
		})
	}
}

func TestBufferedActionAfterRuleSuccess(t *testing.T) {
	for _, action := range []uint16{report.APPLY_ACT_DROP, report.APPLY_ACT_FORW} {
		s, c, q := newPlanFixture(t)
		c.replies[gtp5gnl.CMD_GET_FAR] = nl.AttrList{
			{Type: gtp5gnl.FAR_APPLY_ACTION, Value: nl.AttrU16(action)},
			{Type: gtp5gnl.FAR_RELATED_TO_PDR, Value: nl.AttrU16(9)},
		}
		// Omit forwarding parameters to exercise WritePacket failure after Pop.
		c.replies[gtp5gnl.CMD_GET_PDR] = nl.AttrList{{Type: gtp5gnl.PDR_ID, Value: nl.AttrU16(9)}}
		c.replies[gtp5gnl.CMD_GET_REPORT] = nl.AttrList{{Type: gtp5gnl.UR, Value: nl.AttrList{
			{Type: gtp5gnl.UR_URRID, Value: nl.AttrU32(3)},
		}}}
		patch := []rules.FARPatch{{FARID: 1, ApplyAction: &action}}
		result, err := s.Modify(&rules.RuleChangeSet{SEID: 42, UpdateFARs: patch, QueryURRs: []uint32{3}})
		require.NoError(t, err)
		require.Len(t, result.USAReports, 1)
		require.Equal(t, uint32(3), result.USAReports[0].URRID)
		require.Zero(t, q.packets)
		want := []byte{gtp5gnl.CMD_ADD_FAR, gtp5gnl.CMD_GET_REPORT, gtp5gnl.CMD_GET_FAR}
		if action == report.APPLY_ACT_FORW {
			want = append(want, gtp5gnl.CMD_GET_PDR)
		}
		require.Equal(t, want, c.commands)

		// The next update starts from the new action and must not drain again.
		c.commands = nil
		_, err = s.Modify(&rules.RuleChangeSet{SEID: 42, UpdateFARs: patch})
		require.NoError(t, err)
		require.Equal(t, []byte{gtp5gnl.CMD_ADD_FAR}, c.commands)
	}
}
