package pfcp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
	"github.com/free5gc/go-upf/pkg/factory"
)

const (
	fteidV4   = 0x01
	fteidCh   = 0x04
	fteidChID = 0x08
)

// fteidDriver keeps the PDRs given to the forwarder, and the IDs of those that it removes. Like gtp5g, it gives a
// PDR plan the URR IDs of the PDR, and a usage report for each URR queried.
type fteidDriver struct {
	forwarder.SessionDatapath
	pdrs    map[uint16]rules.PDRConfig
	updated map[uint16]bool
	removed []uint16
}

func (d *fteidDriver) Establish(c *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	return d.Modify(c)
}

func (d *fteidDriver) Modify(c *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	for _, pdr := range c.CreatePDRs {
		d.pdrs[pdr.PDRID] = pdr
	}
	for _, pdr := range c.UpdatePDRs {
		d.pdrs[pdr.PDRID] = d.pdrs[pdr.PDRID].Merge(pdr)
		d.updated[pdr.PDRID] = true
	}
	for _, id := range c.RemovePDRs {
		delete(d.pdrs, id)
		d.removed = append(d.removed, id)
	}
	result := removedRules(c)
	for _, id := range c.QueryURRs {
		result.USAReports = append(result.USAReports, report.USAReport{URRID: id})
	}
	return result, nil
}

func (d *fteidDriver) Cleanup(c *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	return d.Modify(c)
}

// newFTEIDFixture is a UPF of Node ID 127.0.0.1 and GTP-U address 127.0.0.8, associated with the SMF 127.0.0.2,
// that chooses TEIDs from 1.
func newFTEIDFixture(t *testing.T, strict bool) (*PfcpServer, *fteidDriver, *net.UDPConn) {
	t.Helper()
	d := &fteidDriver{pdrs: make(map[uint16]rules.PDRConfig), updated: make(map[uint16]bool)}
	s := NewPfcpServer(&factory.Config{
		Pfcp: &factory.Pfcp{
			Addr: "127.0.0.1", NodeID: "127.0.0.1", RetransTimeout: time.Minute, StrictFTEIDAllocation: strict,
		},
		Gtpu: &factory.Gtpu{Forwarder: "gtp5g", IfList: []factory.IfInfo{{Addr: "127.0.0.8", Type: "N3"}}},
	}, forwarder.Empty{})
	s.dispatcher.node.newDatapath = func(uint64) forwarder.SessionDatapath { return d }
	s.dispatcher.node.fteids.last = 0
	var err error
	s.conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.conn.Close()) })
	t.Cleanup(s.stopTransactions)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, peer.Close()) })
	s.dispatcher.node.EstablishAssociation("127.0.0.2", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 8805})
	return s, d, peer
}

func chooseFTEID(chid uint8) *ie.IE {
	if chid == 0 {
		return ie.NewFTEID(fteidV4|fteidCh, 0, nil, nil, 0)
	}
	return ie.NewFTEID(fteidV4|fteidCh|fteidChID, 0, nil, nil, chid)
}

func cpFTEID(teid uint32) *ie.IE {
	return ie.NewFTEID(fteidV4, teid, net.ParseIP("127.0.0.8"), nil, 0)
}

func uplinkPDR(id uint16, fteid *ie.IE) *ie.IE {
	return ie.NewCreatePDR(ie.NewPDRID(id), ie.NewPrecedence(255),
		ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), fteid), ie.NewFARID(1))
}

func establish(t *testing.T, s *PfcpServer, peer *net.UDPConn, cpSEID uint64, ies ...*ie.IE,
) *message.SessionEstablishmentResponse {
	t.Helper()
	ies = append([]*ie.IE{
		ie.NewNodeID("127.0.0.2", "", ""),
		ie.NewFSEID(cpSEID, net.ParseIP("127.0.0.2"), nil),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(0x02)),
	}, ies...)
	msg := exchangePeerGuardRequest(t, s, peer, message.NewSessionEstablishmentRequest(0, 0, 0, uint32(cpSEID), 0, ies...))
	rsp, ok := msg.(*message.SessionEstablishmentResponse)
	require.True(t, ok)
	return rsp
}

func modify(t *testing.T, s *PfcpServer, peer *net.UDPConn, upSEID uint64, seq uint32, ies ...*ie.IE,
) *message.SessionModificationResponse {
	t.Helper()
	msg := exchangePeerGuardRequest(t, s, peer, message.NewSessionModificationRequest(0, 0, upSEID, seq, 0, ies...))
	rsp, ok := msg.(*message.SessionModificationResponse)
	require.True(t, ok)
	return rsp
}

func requireCause(t *testing.T, want uint8, cause *ie.IE) {
	t.Helper()
	require.NotNil(t, cause)
	got, err := cause.Cause()
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func upSEID(t *testing.T, rsp *message.SessionEstablishmentResponse) uint64 {
	t.Helper()
	require.NotNil(t, rsp.UPFSEID)
	fseid, err := rsp.UPFSEID.FSEID()
	require.NoError(t, err)
	return fseid.SEID
}

// createdFTEIDs gives the Local F-TEID of each Created PDR, by PDR ID.
func createdFTEIDs(t *testing.T, pdrs []*ie.IE) map[uint16]*ie.FTEIDFields {
	t.Helper()
	fteids := make(map[uint16]*ie.FTEIDFields)
	for _, pdr := range pdrs {
		id, err := pdr.PDRID()
		require.NoError(t, err)
		children, err := pdr.CreatedPDR()
		require.NoError(t, err)
		for _, child := range children {
			if child.Type == ie.FTEID {
				fteids[id], err = child.FTEID()
				require.NoError(t, err)
			}
		}
	}
	return fteids
}

func installedFTEID(t *testing.T, d *fteidDriver, id uint16) *ie.FTEIDFields {
	t.Helper()
	pdr := d.pdrs[id]
	require.NotNil(t, pdr.PDI)
	fteid := pdr.PDI.FTEID
	require.NotNil(t, fteid)
	value, err := ie.NewFTEID(fteid.Flags, fteid.TEID, fteid.IPv4Address, fteid.IPv6Address, fteid.ChooseID).FTEID()
	require.NoError(t, err)
	return value
}

func installedNetworkInstance(t *testing.T, d *fteidDriver, id uint16) string {
	t.Helper()
	require.NotNil(t, d.pdrs[id].PDI)
	return d.pdrs[id].PDI.NetworkInstance
}

func TestAssociationSetupAdvertisesFTUP(t *testing.T) {
	// FTUP with an IPv4 GTP-U address; PDIU, the Traffic Endpoints, without one too.
	for _, gtpu := range []bool{true, false} {
		s, _, peer := newFTEIDFixture(t, false)
		if !gtpu {
			s.dispatcher.node.fteids.addr = nil
		}
		req := message.NewAssociationSetupRequest(1,
			ie.NewNodeID("127.0.0.2", "", ""), ie.NewRecoveryTimeStamp(time.Now()))
		msg := exchangePeerGuardRequest(t, s, peer, req)
		rsp, ok := msg.(*message.AssociationSetupResponse)
		require.True(t, ok)
		requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
		require.NotNil(t, rsp.UPFunctionFeatures)
		require.Equal(t, gtpu, rsp.UPFunctionFeatures.HasFTUP())
		require.True(t, rsp.UPFunctionFeatures.HasPDIU())
	}
}

func TestSessionEstablishmentChoosesFTEID(t *testing.T) {
	s, d, peer := newFTEIDFixture(t, false)
	rsp := establish(t, s, peer, 0x10,
		uplinkPDR(1, chooseFTEID(7)),
		uplinkPDR(2, chooseFTEID(7)),
		uplinkPDR(3, chooseFTEID(0)),
		ie.NewCreatePDR(ie.NewPDRID(4), ie.NewPrecedence(255), ie.NewPDI(
			ie.NewSourceInterface(ie.SrcInterfaceCore), ie.NewUEIPAddress(0x02, "10.60.0.1", "", 0, 0),
		), ie.NewFARID(1)),
	)
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)

	// A Created PDR with its F-TEID for each PDR that asked for one (TS 29.244 clause 5.5.3).
	created := createdFTEIDs(t, rsp.CreatedPDR)
	require.Len(t, created, 3)
	for _, id := range []uint16{1, 2, 3} {
		fteid := created[id]
		require.NotNil(t, fteid, "PDR %d", id)
		require.False(t, fteid.HasCh(), "PDR %d", id)
		require.True(t, fteid.HasIPv4(), "PDR %d", id)
		require.Equal(t, "127.0.0.8", fteid.IPv4Address.String(), "PDR %d", id)
		require.NotZero(t, fteid.TEID, "PDR %d", id)
		// The forwarder has the PDR with the F-TEID that the UP function chose.
		require.Equal(t, fteid, installedFTEID(t, d, id), "PDR %d", id)
	}
	// The same F-TEID for the same CHOOSE ID, another one without.
	require.Equal(t, created[1].TEID, created[2].TEID)
	require.NotEqual(t, created[1].TEID, created[3].TEID)

	alloc := &s.dispatcher.node.fteids
	require.Equal(t, 2, alloc.teids[created[1].TEID].pdrs)
	require.Equal(t, 1, alloc.teids[created[3].TEID].pdrs)

	// The deletion of the session frees its F-TEIDs.
	del := exchangePeerGuardRequest(t, s, peer, message.NewSessionDeletionRequest(0, 0, upSEID(t, rsp), 2, 0))
	requireCause(t, ie.CauseRequestAccepted, del.(*message.SessionDeletionResponse).Cause)
	require.Empty(t, alloc.teids)
}

func TestSessionModificationChoosesFTEID(t *testing.T) {
	s, d, peer := newFTEIDFixture(t, false)
	alloc := &s.dispatcher.node.fteids
	est := establish(t, s, peer, 0x10, uplinkPDR(1, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, est.Cause)
	first := createdFTEIDs(t, est.CreatedPDR)[1]
	seid := upSEID(t, est)

	// A new PDR that asks for an F-TEID gets one, in a Created PDR.
	rsp := modify(t, s, peer, seid, 2, uplinkPDR(2, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	created := createdFTEIDs(t, rsp.CreatedPDR)
	require.Len(t, created, 1)
	require.Equal(t, created[2], installedFTEID(t, d, 2))
	require.NotEqual(t, first.TEID, created[2].TEID)

	// An Update PDR cannot ask for one: on N4, no Updated PDR returns it (TS 29.244 Table 7.5.5.5-1).
	choose := ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), chooseFTEID(0)))
	requireCause(t, ie.CauseRuleCreationModificationFailure, modify(t, s, peer, seid, 3, choose).Cause)
	require.Len(t, alloc.teids, 2)

	// The F-TEID of a removed PDR is freed, and so is that of a PDR updated to another F-TEID.
	update := ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), cpFTEID(0x2001)))
	rsp = modify(t, s, peer, seid, 4, ie.NewRemovePDR(ie.NewPDRID(2)), update)
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Empty(t, rsp.UpdatedPDR)
	require.NotContains(t, alloc.teids, created[2].TEID)
	require.NotContains(t, alloc.teids, first.TEID)
	require.Contains(t, alloc.teids, uint32(0x2001))
}

func TestStrictFTEIDAllocation(t *testing.T) {
	s, _, peer := newFTEIDFixture(t, true)
	alloc := &s.dispatcher.node.fteids

	// A new PDR with an F-TEID of the SMF is rejected (TS 29.244 clause 5.5.1), and the F-TEID chosen for
	// another PDR of the request is freed.
	rsp := establish(t, s, peer, 0x10, uplinkPDR(1, chooseFTEID(0)), uplinkPDR(2, cpFTEID(100)))
	requireCause(t, ie.CauseInvalidFTEIDAllocationOption, rsp.Cause)
	require.Nil(t, rsp.UPFSEID)
	require.Empty(t, alloc.teids)

	// But not in the establishment of a session that is restored.
	rsp = establish(t, s, peer, 0x11, uplinkPDR(1, cpFTEID(100)), ie.NewPFCPSEReqFlags(0x01))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Empty(t, rsp.CreatedPDR)
	seid := upSEID(t, rsp)

	// A PDR keeps its F-TEID, and cannot take another one of the SMF.
	keep := ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), cpFTEID(100)))
	requireCause(t, ie.CauseRequestAccepted, modify(t, s, peer, seid, 3, keep).Cause)
	change := ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), cpFTEID(101)))
	requireCause(t, ie.CauseInvalidFTEIDAllocationOption, modify(t, s, peer, seid, 4, change).Cause)
	require.Contains(t, alloc.teids, uint32(100))
	require.NotContains(t, alloc.teids, uint32(101))

	// An Update PDR of a PDR that does not exist is a rule that does not exist, whatever its F-TEID.
	unknown := ie.NewUpdatePDR(ie.NewPDRID(9), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), cpFTEID(102)))
	requireCause(t, ie.CauseRuleCreationModificationFailure, modify(t, s, peer, seid, 5, unknown).Cause)
}

func TestRestorationFTEIDInUse(t *testing.T) {
	for name, strict := range map[string]bool{"lenient": false, "strict": true} {
		t.Run(name, func(t *testing.T) {
			s, _, peer := newFTEIDFixture(t, strict)
			resti := ie.NewPFCPSEReqFlags(0x01)

			// A TEID that the UP function chose, and one of the SMF that a restored session has on two PDRs.
			rsp := establish(t, s, peer, 0x10, uplinkPDR(1, chooseFTEID(0)))
			requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
			chosen := createdFTEIDs(t, rsp.CreatedPDR)[1].TEID
			rsp = establish(t, s, peer, 0x11, uplinkPDR(1, cpFTEID(0x2001)), uplinkPDR(2, cpFTEID(0x2001)), resti)
			requireCause(t, ie.CauseRequestAccepted, rsp.Cause)

			// Another restored session cannot have either. TS 23.527 clause 4.3.2 excludes cause 86 for a TEID
			// that another session has, and TS 29.244 Table 8.2.1-1 cause 71 for a restoration.
			for _, teid := range []uint32{chosen, 0x2001} {
				rsp = establish(t, s, peer, 0x12, uplinkPDR(1, cpFTEID(teid)), resti)
				requireCause(t, ie.CauseRequestRejected, rsp.Cause)
				require.Nil(t, rsp.UPFSEID)
			}
			require.Equal(t, 1, s.dispatcher.node.fteids.teids[chosen].pdrs)
			require.Equal(t, 2, s.dispatcher.node.fteids.teids[0x2001].pdrs)
		})
	}
}

func TestFTEIDsNotReusedAfterRestart(t *testing.T) {
	// A restarted UPF does not choose again the TEIDs of its previous run (TS 23.527 clause 4.3.2).
	cfg := &factory.Config{Pfcp: &factory.Pfcp{NodeID: "127.0.0.1"}}
	before, after := newFTEIDAllocator(cfg), newFTEIDAllocator(cfg)
	require.NotEqual(t, before.choose(nil, nil), after.choose(nil, nil))
}

func TestLenientFTEIDAllocation(t *testing.T) {
	s, _, peer := newFTEIDFixture(t, false)

	// An F-TEID of the SMF is taken, as before, and returned in no Created PDR.
	rsp := establish(t, s, peer, 0x10, uplinkPDR(1, cpFTEID(1)))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Empty(t, rsp.CreatedPDR)

	// The UP function never chooses a TEID in use, or one of the SMF in the same request, before or after.
	rsp = establish(t, s, peer, 0x11, uplinkPDR(1, cpFTEID(2)), uplinkPDR(2, chooseFTEID(0)), uplinkPDR(3, cpFTEID(3)))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	chosen := createdFTEIDs(t, rsp.CreatedPDR)[2].TEID
	require.Equal(t, uint32(4), chosen)

	// An F-TEID that the UP function chose belongs to its session: another session cannot take it.
	rsp2 := establish(t, s, peer, 0x12, uplinkPDR(1, cpFTEID(chosen)))
	requireCause(t, ie.CauseInvalidFTEIDAllocationOption, rsp2.Cause)

	// Its session can, for a PDR that it adds.
	mod := modify(t, s, peer, upSEID(t, rsp), 4, uplinkPDR(4, cpFTEID(chosen)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, 2, s.dispatcher.node.fteids.teids[chosen].pdrs)
}

func endpointPDR(id uint16, te *ie.IE) *ie.IE {
	return ie.NewCreatePDR(ie.NewPDRID(id), ie.NewPrecedence(255),
		ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), te), ie.NewFARID(1))
}

// createdEndpoints gives the Local F-TEID of each Created Traffic Endpoint, by Traffic Endpoint ID.
func createdEndpoints(t *testing.T, endpoints []*ie.IE) map[uint8]*ie.FTEIDFields {
	t.Helper()
	fteids := make(map[uint8]*ie.FTEIDFields)
	for _, endpoint := range endpoints {
		id, err := endpoint.TrafficEndpointID()
		require.NoError(t, err)
		fteids[id], err = endpoint.LocalFTEID()
		require.NoError(t, err)
	}
	return fteids
}

func TestTrafficEndpoints(t *testing.T) {
	// A strict UP function: no PDR has an F-TEID of the CP function, the Traffic Endpoint has it.
	s, d, peer := newFTEIDFixture(t, true)
	alloc := &s.dispatcher.node.fteids
	te1 := ie.NewTrafficEndpointID(1)
	rsp := establish(t, s, peer, 0x10,
		ie.NewCreateTrafficEndpoint(te1, chooseFTEID(0), ie.NewNetworkInstance("internet")),
		endpointPDR(1, te1), endpointPDR(2, te1),
	)
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Empty(t, rsp.CreatedPDR)
	endpoint := createdEndpoints(t, rsp.CreatedTrafficEndpoint)[1]
	require.NotNil(t, endpoint)
	require.Equal(t, "127.0.0.8", endpoint.IPv4Address.String())
	for _, id := range []uint16{1, 2} {
		require.Equal(t, endpoint, installedFTEID(t, d, id), "PDR %d", id)
	}
	seid := upSEID(t, rsp)

	// A PDR that a later request creates or updates refers to it, and has its F-TEID.
	update := ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), te1))
	mod := modify(t, s, peer, seid, 2, endpointPDR(3, te1), update)
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Empty(t, mod.CreatedPDR)
	require.True(t, d.updated[1])
	for _, id := range []uint16{1, 3} {
		require.Equal(t, endpoint, installedFTEID(t, d, id), "PDR %d", id)
	}
	require.Equal(t, 4, alloc.teids[endpoint.TEID].pdrs, "three PDRs and the Traffic Endpoint")

	// A PDR cannot refer to a Traffic Endpoint that does not exist, or by an ID that does not parse.
	for seq, te := range []*ie.IE{ie.NewTrafficEndpointID(9), ie.New(ie.TrafficEndpointID, nil)} {
		mod = modify(t, s, peer, seid, uint32(3+seq), endpointPDR(4, te))
		requireCause(t, ie.CauseRuleCreationModificationFailure, mod.Cause)
	}

	// An updated Traffic Endpoint updates the PDRs that refer to it (TS 29.244 clause 5.2.1A.2).
	mod = modify(t, s, peer, seid, 5, ie.NewUpdateTrafficEndpoint(te1, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	updated := createdEndpoints(t, mod.CreatedUpdatedTrafficEndpoint)[1]
	require.NotNil(t, updated)
	require.NotEqual(t, endpoint.TEID, updated.TEID)
	for _, id := range []uint16{1, 2, 3} {
		require.True(t, d.updated[id], "PDR %d", id)
		require.Equal(t, updated, installedFTEID(t, d, id), "PDR %d", id)
		// with the IEs that the update does not replace (Table 7.5.4.13-1 NOTE 1)
		require.Equal(t, "internet", installedNetworkInstance(t, d, id), "PDR %d", id)
	}
	require.NotContains(t, alloc.teids, endpoint.TEID)

	// A removed Traffic Endpoint removes its PDRs, and frees its F-TEID.
	mod = modify(t, s, peer, seid, 6, ie.NewRemoveTrafficEndpoint(te1))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.ElementsMatch(t, []uint16{1, 2, 3}, d.removed)
	require.Empty(t, alloc.teids)
	session, err := s.dispatcher.node.Session(seid)
	require.NoError(t, err)
	require.Empty(t, session.trafficEndpoints)
	require.Empty(t, session.PDRIDs)

	// The deletion of the session frees the F-TEID of a Traffic Endpoint.
	mod = modify(t, s, peer, seid, 7, ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(2), chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Len(t, alloc.teids, 1)
	del := exchangePeerGuardRequest(t, s, peer, message.NewSessionDeletionRequest(0, 0, seid, 8, 0))
	requireCause(t, ie.CauseRequestAccepted, del.(*message.SessionDeletionResponse).Cause)
	require.Empty(t, alloc.teids)
}

func TestTrafficEndpointsAndPDRsOfOneRequest(t *testing.T) {
	s, d, peer := newFTEIDFixture(t, false)
	alloc := &s.dispatcher.node.fteids
	alloc.last = 99
	te1 := ie.NewTrafficEndpointID(1)

	// The UP function never chooses for a PDR the TEID of the CP function in a Traffic Endpoint of the request.
	rsp := establish(t, s, peer, 0x10,
		ie.NewCreateTrafficEndpoint(te1, cpFTEID(100)), uplinkPDR(1, chooseFTEID(0)), endpointPDR(2, te1))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Empty(t, rsp.CreatedTrafficEndpoint)
	require.Equal(t, uint32(101), createdFTEIDs(t, rsp.CreatedPDR)[1].TEID)
	seid := upSEID(t, rsp)
	mod := modify(t, s, peer, seid, 2, ie.NewUpdateTrafficEndpoint(te1, cpFTEID(102)), uplinkPDR(3, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, uint32(103), createdFTEIDs(t, mod.CreatedPDR)[3].TEID)
	require.Equal(t, uint32(102), installedFTEID(t, d, 2).TEID)

	// A PDR updated without a PDI keeps its Traffic Endpoint, as the request updates it.
	keep := ie.NewUpdatePDR(ie.NewPDRID(2), ie.NewPrecedence(100))
	mod = modify(t, s, peer, seid, 3, ie.NewUpdateTrafficEndpoint(te1, chooseFTEID(0)), keep)
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	updated := createdEndpoints(t, mod.CreatedUpdatedTrafficEndpoint)[1]
	require.NotNil(t, updated)
	require.Equal(t, updated, installedFTEID(t, d, 2))
	require.NotContains(t, alloc.teids, uint32(102))

	// A request cannot both remove a Traffic Endpoint, which removes its PDRs, and update one of them.
	mod = modify(t, s, peer, seid, 4, ie.NewRemoveTrafficEndpoint(te1), keep)
	requireCause(t, ie.CauseRuleCreationModificationFailure, mod.Cause)
	session, err := s.dispatcher.node.Session(seid)
	require.NoError(t, err)
	require.Contains(t, session.trafficEndpoints, uint8(1))
	require.Contains(t, session.PDRIDs, uint16(2))

	// A rejected request frees the TEID that it chose for a Traffic Endpoint.
	held := len(alloc.teids)
	mod = modify(t, s, peer, seid, 5,
		ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(2), chooseFTEID(0)), endpointPDR(4, ie.NewTrafficEndpointID(9)))
	requireCause(t, ie.CauseRuleCreationModificationFailure, mod.Cause)
	require.Len(t, alloc.teids, held)

	// Rejected: a Create Traffic Endpoint of an ID in use, an Update or Remove Traffic Endpoint of an unknown ID, a
	// Remove Traffic Endpoint of one that the request creates or updates (TS 29.244 clause 6.3.3.2), and a PDI with
	// both a Traffic Endpoint ID and a Local F-TEID (Table 7.5.2.2-2).
	te2 := ie.NewTrafficEndpointID(2)
	for seq, ies := range [][]*ie.IE{
		{ie.NewCreateTrafficEndpoint(te1, chooseFTEID(0))},
		{ie.NewUpdateTrafficEndpoint(te2, chooseFTEID(0))},
		{ie.NewRemoveTrafficEndpoint(te2)},
		{ie.NewCreateTrafficEndpoint(te2, chooseFTEID(0)), ie.NewRemoveTrafficEndpoint(te2)},
		{ie.NewUpdateTrafficEndpoint(te1, chooseFTEID(0)), ie.NewRemoveTrafficEndpoint(te1)},
		{ie.NewCreatePDR(ie.NewPDRID(4), ie.NewPrecedence(255),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), te1, chooseFTEID(0)), ie.NewFARID(1))},
	} {
		mod = modify(t, s, peer, seid, uint32(6+seq), ies...)
		requireCause(t, ie.CauseRuleCreationModificationFailure, mod.Cause)
	}
	require.Len(t, alloc.teids, held)
	require.Len(t, session.trafficEndpoints, 1)
	require.Len(t, session.PDRIDs, 3)

	// A PDR updated with a PDI of its own no longer refers to its Traffic Endpoint, in the request that updates
	// that Traffic Endpoint and in a later one.
	own := ie.NewUpdatePDR(ie.NewPDRID(2), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), cpFTEID(0x2001)))
	mod = modify(t, s, peer, seid, 12, ie.NewUpdateTrafficEndpoint(te1, chooseFTEID(0)), own)
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, uint32(0x2001), installedFTEID(t, d, 2).TEID)
	mod = modify(t, s, peer, seid, 13, ie.NewUpdateTrafficEndpoint(te1, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, uint32(0x2001), installedFTEID(t, d, 2).TEID)
}

func TestTrafficEndpointUsageReports(t *testing.T) {
	s, d, peer := newFTEIDFixture(t, false)
	te1 := ie.NewTrafficEndpointID(1)
	rsp := establish(t, s, peer, 0x10,
		ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(0, 1, 0), ie.NewReportingTriggers(0, 0, 0)),
		ie.NewCreateTrafficEndpoint(te1, chooseFTEID(0)),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(255),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), te1), ie.NewFARID(1), ie.NewURRID(1)),
		endpointPDR(2, te1),
	)
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	seid := upSEID(t, rsp)

	// An updated Traffic Endpoint leaves the URRs of its PDRs as they are: no usage report.
	mod := modify(t, s, peer, seid, 2, ie.NewUpdateTrafficEndpoint(te1, ie.NewNetworkInstance("internet")))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Empty(t, mod.UsageReport)

	// A removed one deletes its PDRs, each once when the request removes one of them too, and the last PDR of the
	// URR, which reports its usage (TS 29.244 clause 5.2.1A.2 NOTE 1).
	mod = modify(t, s, peer, seid, 3, ie.NewRemovePDR(ie.NewPDRID(2)), ie.NewRemoveTrafficEndpoint(te1))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.ElementsMatch(t, []uint16{1, 2}, d.removed)
	require.Len(t, mod.UsageReport, 1)
}

func removedRules(c *rules.RuleChangeSet) *forwarder.ApplyResult {
	return &forwarder.ApplyResult{Removed: forwarder.RemovedRules{
		PDRs: c.RemovePDRs, FARs: c.RemoveFARs, QERs: c.RemoveQERs, URRs: c.RemoveURRs, BARs: c.RemoveBARs,
	}}
}

func TestMovingFTEIDToTrafficEndpointKeepsAllocationOwner(t *testing.T) {
	s, _, peer := newFTEIDFixture(t, false)
	rsp := establish(t, s, peer, 0x10, uplinkPDR(1, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	teid := createdFTEIDs(t, rsp.CreatedPDR)[1].TEID
	seid := upSEID(t, rsp)
	mod := modify(t, s, peer, seid, 2,
		ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(1), cpFTEID(teid)),
		ie.NewRemovePDR(ie.NewPDRID(1)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	session, err := s.dispatcher.node.Session(seid)
	require.NoError(t, err)
	use := s.dispatcher.node.fteids.teids[teid]
	require.NotNil(t, use)
	require.Same(t, session, use.owner)
	require.Equal(t, 1, use.pdrs)
}

// repeatedFTEIDFixture is a UPF with a session that owns a TEID that the UP function chose, for PDR 1.
func repeatedFTEIDFixture(t *testing.T) (*PfcpServer, *fteidDriver, *net.UDPConn, uint32, func()) {
	t.Helper()
	s, d, peer := newFTEIDFixture(t, false)
	victim := establish(t, s, peer, 0x10, uplinkPDR(1, chooseFTEID(0)))
	requireCause(t, ie.CauseRequestAccepted, victim.Cause)
	owned := createdFTEIDs(t, victim.CreatedPDR)[1].TEID
	session, err := s.dispatcher.node.Session(upSEID(t, victim))
	require.NoError(t, err)
	requireUntouched := func() {
		t.Helper()
		use := s.dispatcher.node.fteids.teids[owned]
		require.NotNil(t, use)
		require.Same(t, session, use.owner)
		require.Equal(t, 1, use.pdrs, "no other session holds the TEID")
	}
	return s, d, peer, owned, requireUntouched
}

// Only the first of repeated Local F-TEIDs is handled (TS 29.244 clause 7.6.10): the one that is checked is the one
// that is installed, and a TEID of another session in a later one is never bound.
func TestPDIRepeatedLocalFTEID(t *testing.T) {
	s, d, peer, owned, requireUntouched := repeatedFTEIDFixture(t)
	pdi := func(fteids ...*ie.IE) *ie.IE {
		return ie.NewPDI(append([]*ie.IE{ie.NewSourceInterface(ie.SrcInterfaceAccess)}, fteids...)...)
	}
	create := func(id uint16, fteids ...*ie.IE) *ie.IE {
		return ie.NewCreatePDR(ie.NewPDRID(id), ie.NewPrecedence(255), pdi(fteids...), ie.NewFARID(1))
	}

	rsp := establish(t, s, peer, 0x11, create(2, cpFTEID(0xBEEF), cpFTEID(owned), cpFTEID(owned)))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Equal(t, uint32(0xBEEF), installedFTEID(t, d, 2).TEID)
	requireUntouched()
	seid := upSEID(t, rsp)

	// The UP function chooses for a first F-TEID that has CH.
	mod := modify(t, s, peer, seid, 0x20, create(3, chooseFTEID(0), cpFTEID(owned)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	chosen := createdFTEIDs(t, mod.CreatedPDR)[3]
	require.NotNil(t, chosen)
	require.NotEqual(t, owned, chosen.TEID)
	require.Equal(t, chosen, installedFTEID(t, d, 3))
	requireUntouched()

	mod = modify(t, s, peer, seid, 0x21,
		ie.NewUpdatePDR(ie.NewPDRID(2), pdi(cpFTEID(0xCAFE), cpFTEID(owned))))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, uint32(0xCAFE), installedFTEID(t, d, 2).TEID)
	requireUntouched()

	// A first F-TEID of another session is rejected, whatever follows it.
	rsp = establish(t, s, peer, 0x12, create(4, cpFTEID(owned), cpFTEID(0xF00D)))
	requireCause(t, ie.CauseInvalidFTEIDAllocationOption, rsp.Cause)
	require.NotContains(t, d.pdrs, uint16(4))
	requireUntouched()
}

func TestTrafficEndpointRepeatedLocalFTEID(t *testing.T) {
	s, d, peer, owned, requireUntouched := repeatedFTEIDFixture(t)
	te1 := ie.NewTrafficEndpointID(1)

	rsp := establish(t, s, peer, 0x11,
		ie.NewCreateTrafficEndpoint(te1, cpFTEID(0xBEEF), cpFTEID(owned)), endpointPDR(2, te1))
	requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
	require.Equal(t, uint32(0xBEEF), installedFTEID(t, d, 2).TEID)
	requireUntouched()

	mod := modify(t, s, peer, upSEID(t, rsp), 0x20,
		ie.NewUpdateTrafficEndpoint(te1, cpFTEID(0xCAFE), cpFTEID(owned)))
	requireCause(t, ie.CauseRequestAccepted, mod.Cause)
	require.Equal(t, uint32(0xCAFE), installedFTEID(t, d, 2).TEID)
	requireUntouched()

	// A first F-TEID of another session is rejected, whatever follows it.
	rsp = establish(t, s, peer, 0x12,
		ie.NewCreateTrafficEndpoint(te1, cpFTEID(owned), cpFTEID(0xF00D)), endpointPDR(4, te1))
	requireCause(t, ie.CauseInvalidFTEIDAllocationOption, rsp.Cause)
	require.NotContains(t, d.pdrs, uint16(4))
	requireUntouched()
}
