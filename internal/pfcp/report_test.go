package pfcp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
)

func TestMergeUSAReports(t *testing.T) {
	t.Run("no pending returns fresh unchanged", func(t *testing.T) {
		fresh := []report.USAReport{{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 5}}}
		require.Equal(t, fresh, mergeUSAReports(nil, fresh))
	})

	t.Run("disjoint URRs are concatenated", func(t *testing.T) {
		pending := []report.USAReport{{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 5}}}
		fresh := []report.USAReport{{URRID: 7, VolumMeasure: report.VolumeMeasure{TotalVolume: 2}}}
		merged := mergeUSAReports(pending, fresh)
		require.Len(t, merged, 2)
		require.Equal(t, uint32(3), merged[0].URRID)
		require.Equal(t, uint32(7), merged[1].URRID)
	})

	t.Run("shared URR sums measurements and widens trigger/time window", func(t *testing.T) {
		start := time.Unix(1_700_000_000, 0)
		mid := start.Add(time.Minute)
		pending := []report.USAReport{{
			URRID:        3,
			USARTrigger:  report.UsageReportTrigger{Flags: report.USAR_TRIG_PERIO},
			VolumMeasure: report.VolumeMeasure{Flags: 1, TotalVolume: 10, UplinkVolume: 6, DownlinkVolume: 4, TotalPktNum: 100},
			DuratMeasure: report.DurationMeasure{DurationValue: 60},
			StartTime:    start,
			EndTime:      mid,
		}}
		fresh := []report.USAReport{{
			URRID:        3,
			USARTrigger:  report.UsageReportTrigger{Flags: report.USAR_TRIG_VOLTH},
			QueryUrrRef:  99,
			VolumMeasure: report.VolumeMeasure{Flags: 2, TotalVolume: 5, UplinkVolume: 3, DownlinkVolume: 2, TotalPktNum: 50},
			DuratMeasure: report.DurationMeasure{DurationValue: 30},
			EndTime:      mid.Add(time.Minute),
		}}
		merged := mergeUSAReports(pending, fresh)
		require.Len(t, merged, 1)
		got := merged[0]
		require.Equal(t, uint32(report.USAR_TRIG_PERIO|report.USAR_TRIG_VOLTH), got.USARTrigger.Flags)
		require.EqualValues(t, 3, got.VolumMeasure.Flags)
		require.Equal(t, uint64(15), got.VolumMeasure.TotalVolume)
		require.Equal(t, uint64(9), got.VolumMeasure.UplinkVolume)
		require.Equal(t, uint64(6), got.VolumMeasure.DownlinkVolume)
		require.Equal(t, uint64(150), got.VolumMeasure.TotalPktNum)
		require.Equal(t, uint64(90), got.DuratMeasure.DurationValue)
		require.Equal(t, uint32(99), got.QueryUrrRef)
		require.Equal(t, start, got.StartTime)
		require.Equal(t, mid.Add(time.Minute), got.EndTime)
	})

	t.Run("fresh zero QueryUrrRef does not clobber pending", func(t *testing.T) {
		pending := []report.USAReport{{URRID: 3, QueryUrrRef: 7}}
		fresh := []report.USAReport{{URRID: 3}}
		merged := mergeUSAReports(pending, fresh)
		require.Equal(t, uint32(7), merged[0].QueryUrrRef)
	})
}

func TestUSAReportTimeoutMergesIntoNextReport(t *testing.T) {
	node, s, _ := cleanupSession(t)
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	addr := s.association.peerAddr

	d.ServeReport(&report.SessReport{SEID: s.LocalID, Reports: []report.Report{
		report.USAReport{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 10}},
	}})
	firstReq, ok := transport.req.(*sessionReportRequest)
	require.True(t, ok)
	require.Len(t, firstReq.usars, 1)

	require.NoError(t, d.HandleRequestTimeout(firstReq, addr))
	require.Len(t, s.pendingUSAReports, 1)
	require.Equal(t, uint64(10), s.pendingUSAReports[0].VolumMeasure.TotalVolume)

	d.ServeReport(&report.SessReport{SEID: s.LocalID, Reports: []report.Report{
		report.USAReport{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 5}},
	}})
	secondReq, ok := transport.req.(*sessionReportRequest)
	require.True(t, ok)
	require.Len(t, secondReq.usars, 1)
	require.Equal(t, uint64(15), secondReq.usars[0].VolumMeasure.TotalVolume)
	require.Empty(t, s.pendingUSAReports)
}

func TestUSAReportTimeoutAfterSessionReplacedIsIgnored(t *testing.T) {
	node, s, backend := cleanupSession(t)
	backend.run = func(c *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
		return &forwarder.ApplyResult{
			Removed: forwarder.RemovedRules{PDRs: c.RemovePDRs, QERs: c.RemoveQERs, URRs: c.RemoveURRs},
		}, nil
	}
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)

	d.ServeReport(&report.SessReport{SEID: s.LocalID, Reports: []report.Report{
		report.USAReport{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 10}},
	}})
	timedOutReq := transport.req

	_, err := node.deleteSession(s.LocalID)
	require.NoError(t, err)
	replacement := node.CreateSession(s.association, s.RemoteID)

	require.NoError(t, d.HandleRequestTimeout(timedOutReq, s.association.peerAddr))
	require.Empty(t, replacement.pendingUSAReports)
}

func TestPendingUSAReportsIncludedInCleanup(t *testing.T) {
	node, s, backend := cleanupSession(t)
	s.pendingUSAReports = []report.USAReport{{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 7}}}
	backend.run = func(c *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
		return &forwarder.ApplyResult{
			Removed: forwarder.RemovedRules{PDRs: c.RemovePDRs, QERs: c.RemoveQERs, URRs: c.RemoveURRs},
			USAReports: []report.USAReport{
				{URRID: 3, VolumMeasure: report.VolumeMeasure{TotalVolume: 3}},
			},
		}, nil
	}

	reports, err := node.deleteSession(s.LocalID)

	require.NoError(t, err)
	require.Len(t, reports, 1)
	require.Equal(t, uint64(10), reports[0].VolumMeasure.TotalVolume)
	require.NotZero(t, reports[0].USARTrigger.Flags&report.USAR_TRIG_TERMR)
	require.Empty(t, s.pendingUSAReports)
}
