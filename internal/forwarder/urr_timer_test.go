package forwarder

import (
	"encoding/binary"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/khirono/go-nl"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-gtp5gnl"
	"github.com/free5gc/go-upf/internal/forwarder/perio"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
)

// urrNetlinkConn substitutes kernel acknowledgements while retaining the real
// rule executor and reporting timer service.
type urrNetlinkConn struct {
	t      *testing.T
	fds    [2]int
	seq    int
	failAt int
}

func (c *urrNetlinkConn) Fd() int { return c.fds[0] }

func (c *urrNetlinkConn) Close() {
	for _, fd := range c.fds {
		if err := syscall.Close(fd); err != nil {
			c.t.Errorf("close fake netlink socket: %v", err)
		}
	}
}

func (c *urrNetlinkConn) Read(b []byte) (int, error)  { return syscall.Read(c.fds[0], b) }
func (c *urrNetlinkConn) Write(b []byte) (int, error) { return syscall.Write(c.fds[1], b) }

func (c *urrNetlinkConn) TakeSeq() int {
	c.seq++
	return c.seq
}

func (c *urrNetlinkConn) Writev([]syscall.Iovec) (int, error) {
	var ack [syscall.SizeofNlMsghdr + 4]byte
	binary.NativeEndian.PutUint32(ack[:4], uint32(len(ack)))
	binary.NativeEndian.PutUint16(ack[4:6], syscall.NLMSG_ERROR)
	binary.NativeEndian.PutUint32(ack[8:12], uint32(c.seq))
	binary.NativeEndian.PutUint32(ack[12:16], 1)
	if c.seq == c.failAt {
		code := -int32(syscall.EINVAL)
		binary.NativeEndian.PutUint32(ack[syscall.SizeofNlMsghdr:], uint32(code))
	}
	return c.Write(ack[:])
}

func TestUpdateURRPeriodicTimer(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	conn := &urrNetlinkConn{t: t, fds: fds}
	t.Cleanup(conn.Close)
	mux, err := nl.NewMux()
	require.NoError(t, err)
	muxDone := make(chan error, 1)
	go func() { muxDone <- mux.Serve() }()
	t.Cleanup(func() {
		mux.Close()
		require.NoError(t, <-muxDone)
	})

	var wg sync.WaitGroup
	ps, err := perio.OpenServer(&wg)
	require.NoError(t, err)
	t.Cleanup(func() { ps.Close(); wg.Wait() })
	const seid, target, fastAnchor, slowAnchor = 42, 1, 2, 3
	ticks := make(chan []uint32, 64)
	ps.Handle(nil, func(ids map[uint64][]uint32) (map[uint64][]report.USAReport, error) {
		select {
		case ticks <- ids[seid]:
		default:
		}
		return nil, nil
	})
	g := &Gtp5g{
		link:   &Gtp5gLink{link: &gtp5gnl.Link{Index: 1}},
		client: &gtp5gnl.Client{Client: nl.NewClient(conn, mux)},
		ps:     ps,
		log:    logger.FwderLog,
	}
	s := NewSessionDatapath(g, seid)
	fast, slow := 60*time.Millisecond, 140*time.Millisecond
	periodic := uint32(report.RPT_TRIG_PERIO)
	otherTrigger := uint32(report.RPT_TRIG_VOLTH)
	_, err = s.Establish(&rules.RuleChangeSet{SEID: seid, CreateURRs: []rules.URRConfig{
		{URRID: target, ReportingTriggers: &periodic, MeasurePeriod: &fast},
		{URRID: fastAnchor, ReportingTriggers: &periodic, MeasurePeriod: &fast},
		{URRID: slowAnchor, ReportingTriggers: &periodic, MeasurePeriod: &slow},
	}})
	require.NoError(t, err)

	waitTick := func(anchor uint32) []uint32 {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case ids := <-ticks:
				for _, id := range ids {
					if id == anchor {
						return ids
					}
				}
			case <-deadline:
				t.Fatalf("no periodic tick for URR %d", anchor)
			}
		}
	}
	require.Contains(t, waitTick(fastAnchor), uint32(target))

	waitForTimerUpdates := func(marker uint32) {
		// A fresh timer runs after the modification's queued timer operations.
		ps.AddPeriodReportTimer(seid, marker, 10*time.Millisecond)
		waitTick(marker)
		ps.DelPeriodReportTimer(seid, marker)
	}
	steps := []struct {
		name      string
		patches   []rules.URRPatch
		failAfter int
		wantGroup uint32
	}{
		{"change period only", []rules.URRPatch{{URRID: target, MeasurePeriod: &slow}}, 0, slowAnchor},
		{"unrelated update", []rules.URRPatch{{URRID: target}}, 0, slowAnchor},
		{"disable periodic reports", []rules.URRPatch{{URRID: target, ReportingTriggers: &otherTrigger}}, 0, 0},
		{"enable with saved period", []rules.URRPatch{{URRID: target, ReportingTriggers: &periodic}}, 0, slowAnchor},
		{"failed update preserves period", []rules.URRPatch{{URRID: target, MeasurePeriod: &fast}}, 1, slowAnchor},
		{
			name:      "later failure restores period",
			patches:   []rules.URRPatch{{URRID: target, MeasurePeriod: &fast}, {URRID: slowAnchor}},
			failAfter: 2,
			wantGroup: slowAnchor,
		},
		{
			name:    "disable before changing both fields",
			patches: []rules.URRPatch{{URRID: target, ReportingTriggers: &otherTrigger}},
		},
		{
			name:      "enable periodic reports and change period in one update",
			patches:   []rules.URRPatch{{URRID: target, MeasurePeriod: &fast, ReportingTriggers: &periodic}},
			wantGroup: fastAnchor,
		},
	}
	for i, step := range steps {
		t.Log(step.name)
		if step.failAfter > 0 {
			conn.failAt = conn.seq + step.failAfter
		}
		_, err = s.Modify(&rules.RuleChangeSet{SEID: seid, UpdateURRs: step.patches})
		if step.failAfter > 0 {
			require.ErrorIs(t, err, syscall.EINVAL)
		} else {
			require.NoError(t, err)
		}

		waitForTimerUpdates(uint32(100 + i))
		for _, group := range []uint32{fastAnchor, slowAnchor} {
			ids := waitTick(group)
			if step.wantGroup == group {
				require.Contains(t, ids, uint32(target), step.name)
			} else {
				require.NotContains(t, ids, uint32(target), step.name)
			}
		}
	}

	const newURR = 4
	volumeMeasurement := uint8(0x02)
	// TS 29.244 V17.9.0, clause 6.3.3.2: create and update the same rule in separate requests.
	_, err = s.Modify(&rules.RuleChangeSet{
		SEID: seid,
		CreateURRs: []rules.URRConfig{{
			URRID: newURR, MeasureMethod: &volumeMeasurement, ReportingTriggers: &periodic, MeasurePeriod: &slow,
		}},
	})
	require.NoError(t, err)
	waitForTimerUpdates(200)
	require.Contains(t, waitTick(slowAnchor), uint32(newURR))

	_, err = s.Modify(&rules.RuleChangeSet{
		SEID:       seid,
		UpdateURRs: []rules.URRPatch{{URRID: newURR, MeasurePeriod: &fast}},
	})
	require.NoError(t, err)
	waitForTimerUpdates(201)
	require.Contains(t, waitTick(fastAnchor), uint32(newURR))
	require.NotContains(t, waitTick(slowAnchor), uint32(newURR))
}
