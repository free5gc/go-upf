package pfcp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/logger"
)

func TestAssociationSetupPeerGuard(t *testing.T) {
	for _, tc := range []struct {
		name      string
		peerIP    string
		wantCause uint8
	}{
		{"owner with another source port", "127.0.0.2", ie.CauseRequestAccepted},
		{"other associated peer", "127.0.0.3", ie.CauseRequestRejected},
		{"unassociated peer", "127.0.0.4", ie.CauseRequestRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d, owner, peer := newPeerGuardFixture(t, tc.peerIP)
			node := s.dispatcher.node
			existing := node.CreateSession(owner, 0x1234)
			req := message.NewAssociationSetupRequest(42,
				newIeNodeID(owner.PeerNodeID), ie.NewRecoveryTimeStamp(time.Now()))
			msg := exchangePeerGuardRequest(t, s, peer, req)
			rsp, ok := msg.(*message.AssociationSetupResponse)
			require.True(t, ok, "answered %T", msg)
			require.Equal(t, req.Sequence(), rsp.Sequence())
			requireCause(t, tc.wantCause, rsp.Cause)
			require.NotNil(t, rsp.NodeID)
			require.NotNil(t, rsp.RecoveryTimeStamp)
			require.NotNil(t, rsp.UPFunctionFeatures)

			current, ok := node.Association(owner.PeerNodeID)
			require.True(t, ok)
			session, err := node.Session(existing.LocalID)
			if tc.wantCause == ie.CauseRequestAccepted {
				require.Equal(t, 1, d.deletions)
				require.NotSame(t, owner, current)
				require.Equal(t, peer.LocalAddr(), current.peerAddr)
				require.Error(t, err)
				return
			}
			require.Zero(t, d.deletions)
			require.Same(t, owner, current)
			require.False(t, current.matchesPeer(peer.LocalAddr()))
			require.Contains(t, current.sessionIDs, existing.LocalID)
			require.NoError(t, err)
			require.Same(t, existing, session)
		})
	}
}

func TestAssociationSetupNewNodeAndReestablishment(t *testing.T) {
	t.Run("establish new IPv4 and FQDN associations", func(t *testing.T) {
		for _, nodeID := range []string{"127.0.0.4", "smf-1.example.com"} {
			s, _, _, peer := newPeerGuardFixture(t, "127.0.0.4")
			req := message.NewAssociationSetupRequest(10,
				newIeNodeID(nodeID), ie.NewRecoveryTimeStamp(time.Now()))
			rsp, ok := exchangePeerGuardRequest(t, s, peer, req).(*message.AssociationSetupResponse)
			require.True(t, ok)
			requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
			require.NotNil(t, rsp.NodeID)
			require.NotNil(t, rsp.RecoveryTimeStamp)
			require.NotNil(t, rsp.UPFunctionFeatures)

			assoc, exists := s.dispatcher.node.Association(nodeID)
			require.True(t, exists)
			require.Equal(t, peer.LocalAddr(), assoc.peerAddr)
		}
	})

	t.Run("owner re-establishes regardless of Recovery Time Stamp", func(t *testing.T) {
		baseTime := time.Unix(1_700_000_000, 0)
		for _, tc := range []struct {
			name      string
			timestamp time.Time
		}{
			{"older timestamp", baseTime.Add(-time.Hour)},
			{"same timestamp", baseTime},
			{"newer timestamp", baseTime.Add(time.Hour)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, d, owner, peer := newPeerGuardFixture(t, "127.0.0.2")
				existing := s.dispatcher.node.CreateSession(owner, 0x1234)
				req := message.NewAssociationSetupRequest(20,
					newIeNodeID(owner.PeerNodeID), ie.NewRecoveryTimeStamp(tc.timestamp))
				rsp, ok := exchangePeerGuardRequest(t, s, peer, req).(*message.AssociationSetupResponse)
				require.True(t, ok)
				requireCause(t, ie.CauseRequestAccepted, rsp.Cause)
				require.Equal(t, 1, d.deletions)

				current, exists := s.dispatcher.node.Association(owner.PeerNodeID)
				require.True(t, exists)
				require.NotSame(t, owner, current)
				require.True(t, current.matchesPeer(peer.LocalAddr()))
				_, sessErr := s.dispatcher.node.Session(existing.LocalID)
				require.Error(t, sessErr)

				// New sessions can be established under the replacement association.
				estReq := message.NewSessionEstablishmentRequest(0, 0, 0, 21, 0,
					newIeNodeID(owner.PeerNodeID),
					ie.NewFSEID(0x5678, net.ParseIP("127.0.0.2"), nil),
				)
				estRsp, ok := exchangePeerGuardRequest(t, s, peer, estReq).(*message.SessionEstablishmentResponse)
				require.True(t, ok)
				requireCause(t, ie.CauseRequestAccepted, estRsp.Cause)
				require.Equal(t, 1, d.establishments)
			})
		}
	})

	t.Run("new peer can establish after graceful release", func(t *testing.T) {
		s, d, owner, ownerPeer := newPeerGuardFixture(t, "127.0.0.2")
		existing := s.dispatcher.node.CreateSession(owner, 0x1234)

		relReq := message.NewAssociationReleaseRequest(30, newIeNodeID(owner.PeerNodeID))
		relRsp, ok := exchangePeerGuardRequest(t, s, ownerPeer, relReq).(*message.AssociationReleaseResponse)
		require.True(t, ok)
		requireCause(t, ie.CauseRequestAccepted, relRsp.Cause)
		require.Equal(t, 1, d.deletions)
		_, exists := s.dispatcher.node.Association(owner.PeerNodeID)
		require.False(t, exists)
		_, sessErr := s.dispatcher.node.Session(existing.LocalID)
		require.Error(t, sessErr)

		newPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.4")})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, newPeer.Close()) })

		setupReq := message.NewAssociationSetupRequest(31,
			newIeNodeID(owner.PeerNodeID), ie.NewRecoveryTimeStamp(time.Now()))
		setupRsp, ok := exchangePeerGuardRequest(t, s, newPeer, setupReq).(*message.AssociationSetupResponse)
		require.True(t, ok)
		requireCause(t, ie.CauseRequestAccepted, setupRsp.Cause)

		rebound, exists := s.dispatcher.node.Association(owner.PeerNodeID)
		require.True(t, exists)
		require.Equal(t, newPeer.LocalAddr(), rebound.peerAddr)
	})

	t.Run("owner session remains usable after rejected setup from another peer", func(t *testing.T) {
		s, d, owner, otherPeer := newPeerGuardFixture(t, "127.0.0.4")
		existing := s.dispatcher.node.CreateSession(owner, 0x1234)

		setupReq := message.NewAssociationSetupRequest(40,
			newIeNodeID(owner.PeerNodeID), ie.NewRecoveryTimeStamp(time.Now()))
		setupRsp, ok := exchangePeerGuardRequest(t, s, otherPeer, setupReq).(*message.AssociationSetupResponse)
		require.True(t, ok)
		requireCause(t, ie.CauseRequestRejected, setupRsp.Cause)
		require.Zero(t, d.deletions)

		ownerPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, ownerPeer.Close()) })

		delReq := message.NewSessionDeletionRequest(0, 0, existing.LocalID, 41, 0)
		delRsp, ok := exchangePeerGuardRequest(t, s, ownerPeer, delReq).(*message.SessionDeletionResponse)
		require.True(t, ok)
		requireCause(t, ie.CauseRequestAccepted, delRsp.Cause)
		require.Equal(t, 1, d.deletions)
	})
}

func TestAssociationSetupMandatoryIEValidation(t *testing.T) {
	validNodeID := ie.NewNodeID("127.0.0.4", "", "")
	validRTS := ie.NewRecoveryTimeStamp(time.Now())
	for _, tc := range []struct {
		name   string
		nodeID *ie.IE
		rts    *ie.IE
	}{
		{"missing Node ID", nil, validRTS},
		{"undecodable Node ID", ie.New(ie.NodeID, []byte{7, 1, 2, 3, 4}), validRTS},
		{"empty FQDN Node ID", ie.New(ie.NodeID, []byte{ie.NodeIDFQDN, 0}), validRTS},
		{"missing Recovery Time Stamp", validNodeID, nil},
		{"undecodable Recovery Time Stamp", validNodeID, ie.New(ie.RecoveryTimeStamp, []byte{1, 2})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := logger.PfcpLog.WithField("test", t.Name())
			node := NewLocalNode("127.0.0.1", time.Unix(1_700_000_000, 0), forwarder.Empty{}, log)
			transport := &messageTransportMock{}
			dispatcher := newDispatcher(node, transport, log)

			ownerAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 8805}
			owner := node.EstablishAssociation("127.0.0.2", ownerAddr)
			existing := node.CreateSession(owner, 0x1234)

			req := message.NewAssociationSetupRequest(50)
			req.NodeID = tc.nodeID
			req.RecoveryTimeStamp = tc.rts

			err := dispatcher.HandleRequest(req, &net.UDPAddr{IP: net.ParseIP("127.0.0.4"), Port: 8805})
			require.NoError(t, err)
			require.Nil(t, transport.rsp)
			require.Len(t, node.associations, 1)
			got, ok := node.Association("127.0.0.2")
			require.True(t, ok)
			require.Same(t, owner, got)
			sess, err := node.Session(existing.LocalID)
			require.NoError(t, err)
			require.Same(t, existing, sess)
		})
	}
}
