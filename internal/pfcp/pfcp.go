package pfcp

import (
	"encoding/hex"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/ees"
	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/pkg/factory"
	logger_util "github.com/free5gc/util/logger"
)

const (
	RECEIVE_CHANNEL_LEN       = 512
	REPORT_CHANNEL_LEN        = 128
	TRANS_TIMEOUT_CHANNEL_LEN = 64
	MAX_PFCP_MSG_LEN          = 65536
)

type ReceivePacket struct {
	RemoteAddr   net.Addr
	Buf          []byte
	responseOnly bool
}

type TransType int

const (
	TX TransType = iota
	RX
)

type TransactionTimeout struct {
	TrType TransType
	TrID   string
}

type PfcpServer struct {
	eesMu      sync.RWMutex
	eesReport  func(report.SessReport, ees.SessionContext)
	cfg        *factory.Config
	listen     string
	dispatcher *Dispatcher
	rcvCh      chan ReceivePacket
	srCh       chan report.SessReport
	trToCh     chan TransactionTimeout
	conn       *net.UDPConn
	reportUDP6 *net.UDPConn
	reportWG   sync.WaitGroup
	reportDone chan struct{}
	txTrans    map[string]*TxTransaction // key: RemoteAddr-Sequence
	rxTrans    map[string]*RxTransaction // key: RemoteAddr-Sequence
	txSeq      uint32
	log        *logrus.Entry
}

func NewPfcpServer(cfg *factory.Config, driver forwarder.Driver) *PfcpServer {
	listen := fmt.Sprintf("%s:%d", cfg.Pfcp.Addr, factory.UpfPfcpDefaultPort)
	log := logger.PfcpLog.WithField(logger_util.FieldListenAddr, listen)
	localNode := NewLocalNode(cfg.Pfcp.NodeID, time.Now(), driver, log)
	localNode.fteids = newFTEIDAllocator(cfg)
	server := &PfcpServer{
		cfg:     cfg,
		listen:  listen,
		rcvCh:   make(chan ReceivePacket, RECEIVE_CHANNEL_LEN),
		srCh:    make(chan report.SessReport, REPORT_CHANNEL_LEN),
		trToCh:  make(chan TransactionTimeout, TRANS_TIMEOUT_CHANNEL_LEN),
		txTrans: make(map[string]*TxTransaction),
		rxTrans: make(map[string]*RxTransaction),
		log:     log,
	}
	server.dispatcher = newDispatcher(localNode, server, log)
	server.dispatcher.eesHandler = server.eesHandler
	return server
}

func (s *PfcpServer) main(wg *sync.WaitGroup) {
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			s.log.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
		}

		s.log.Infoln("pfcp server stopped")
		s.stopTransactions()
		close(s.rcvCh)
		close(s.srCh)
		close(s.trToCh)
		wg.Done()
	}()

	var err error
	laddr, err := net.ResolveUDPAddr("udp4", s.listen)
	if err != nil {
		s.log.Errorf("Resolve err: %+v", err)
		return
	}

	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		s.log.Errorf("Listen err: %+v", err)
		return
	}
	s.conn = conn

	wg.Add(1)
	go s.receiver(wg, conn, nil)

	cleanupTicker := time.NewTicker(time.Second)
	defer cleanupTicker.Stop()
	// This event loop owns PFCP rule state and URR reporting runtime. Handlers
	// run to completion, including response assembly, before the next event.
	// Keeping dispatch synchronous serializes session transactions with reports,
	// association cleanup and timeouts without another lock or worker lifecycle.
	for {
		select {
		case now := <-cleanupTicker.C:
			s.dispatcher.retrySessionCleanup(now)
		case sr := <-s.srCh:
			s.log.Tracef("receive SessReport from srCh")
			s.dispatcher.ServeReport(&sr)
		case rcvPkt := <-s.rcvCh:
			s.log.Tracef("receive buf(len=%d) from rcvCh", len(rcvPkt.Buf))
			if rcvPkt.RemoteAddr == nil {
				// receiver closed
				return
			}

			msg, err := message.Parse(rcvPkt.Buf)
			if err != nil {
				s.log.Errorln(err)
				s.log.Tracef("ignored undecodable message:\n%+v", hex.Dump(rcvPkt.Buf))
				continue
			}

			// This prevents malformed packets with inconsistent length fields
			if err = validatePfcpPacketLength(rcvPkt.Buf); err != nil {
				s.log.Warnf("Invalid PFCP packet from %s: %v", rcvPkt.RemoteAddr, err)
				s.log.Tracef("Rejected packet:\n%+v", hex.Dump(rcvPkt.Buf))
				continue
			}

			trID := fmt.Sprintf("%s-%d", rcvPkt.RemoteAddr, msg.Sequence())
			if isRequest(msg) {
				// The IPv6 report socket uses an ephemeral port for responses only.
				if rcvPkt.responseOnly {
					continue
				}
				s.log.Tracef("receive req pkt from %s", trID)
				rx, ok := s.rxTrans[trID]
				if !ok {
					rx = NewRxTransaction(s, rcvPkt.RemoteAddr, msg.Sequence())
					s.rxTrans[trID] = rx
				}
				needDispatch, err1 := rx.recv(msg, ok)
				if err1 != nil {
					s.log.Warnf("rcvCh: %v", err1)
					continue
				} else if !needDispatch {
					s.log.Debugf("rcvCh: rxtr[%s] req no need to dispatch", trID)
					continue
				}
				err = s.dispatcher.HandleRequest(msg, rcvPkt.RemoteAddr)
				if err != nil {
					s.log.Errorln(err)
					s.log.Tracef("ignored undecodable message:\n%+v", hex.Dump(rcvPkt.Buf))
				}
			} else if isResponse(msg) {
				s.log.Tracef("receive rsp pkt from %s", trID)
				tx, ok := s.txTrans[trID]
				if !ok {
					s.log.Debugf("rcvCh: No txtr[%s] found for rsp", trID)
					continue
				}
				req := tx.recv(msg)
				err = s.dispatcher.HandleResponse(msg, rcvPkt.RemoteAddr, req)
				if err != nil {
					s.log.Errorln(err)
					s.log.Tracef("ignored undecodable message:\n%+v", hex.Dump(rcvPkt.Buf))
				}
			}
		case trTo := <-s.trToCh:
			s.log.Tracef("receive tr timeout (%v) from trToCh", trTo)
			if trTo.TrType == TX {
				tx, ok := s.txTrans[trTo.TrID]
				if !ok {
					s.log.Warnf("trToCh: txtr[%s] not found", trTo.TrID)
					continue
				}
				tx.handleTimeout()
			} else { // RX
				rx, ok := s.rxTrans[trTo.TrID]
				if !ok {
					s.log.Warnf("trToCh: rxtr[%s] not found", trTo.TrID)
					continue
				}
				rx.handleTimeout()
			}
		}
	}
}

func (s *PfcpServer) receiver(wg *sync.WaitGroup, conn *net.UDPConn, done <-chan struct{}) {
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			s.log.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
		}

		s.log.Infoln("pfcp reciver stopped")
		wg.Done()
	}()

	buf := make([]byte, MAX_PFCP_MSG_LEN)
	for {
		s.log.Tracef("receiver starts to read...")
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if done != nil {
				if !errors.Is(err, net.ErrClosed) {
					s.log.Errorf("IPv6 report receiver: %v", err)
				}
				return
			}
			s.log.Errorf("%+v", err)
			// RemoteAddr is nil only here, to notify main() that the
			// receiver has stopped. A received packet always carries a
			// remote address, so it can never be mistaken for this signal.
			s.rcvCh <- ReceivePacket{}
			break
		}

		s.log.Tracef("receiver reads message(len=%d)", n)
		msgBuf := make([]byte, n)
		copy(msgBuf, buf)
		select {
		case s.rcvCh <- ReceivePacket{RemoteAddr: addr, Buf: msgBuf, responseOnly: done != nil}:
		case <-done:
			return
		}
	}
}

func (s *PfcpServer) Start(wg *sync.WaitGroup) {
	s.log.Infoln("starting pfcp server")
	wg.Add(1)
	go s.main(wg)
	s.log.Infoln("pfcp server started")
}

func (s *PfcpServer) Stop() {
	s.log.Infoln("Stopping pfcp server")
	if s.conn != nil {
		err := s.conn.Close()
		if err != nil {
			s.log.Errorf("Stop pfcp server err: %+v", err)
		}
	}
}

func (s *PfcpServer) NotifySessReport(sr report.SessReport) {
	if handler := s.eesHandler(); handler != nil {
		if identity, ok := s.dispatcher.node.eesIdentity(sr.SEID); ok {
			handler(sr, identity)
		}
	}
	s.srCh <- sr
}

// RegisterEESReportHandler installs a buffer-only callback, never a PFCP queue
// writer or network notifier. It is safe to register while the server runs.
func (s *PfcpServer) RegisterEESReportHandler(handler func(report.SessReport, ees.SessionContext)) {
	s.eesMu.Lock()
	defer s.eesMu.Unlock()
	s.eesReport = handler
}

// eesHandler returns the registered EES callback, or nil when EES is disabled.
func (s *PfcpServer) eesHandler() func(report.SessReport, ees.SessionContext) {
	s.eesMu.RLock()
	defer s.eesMu.RUnlock()
	return s.eesReport
}

// deliverEESUsage hands usage already carried in a PFCP response to EES only.
// It never writes srCh, so the usage is not reported to the SMF again and the
// PFCP loop cannot block on its own queue.
func deliverEESUsage(handler func(report.SessReport, ees.SessionContext),
	lSeid uint64, identity ees.SessionContext, usages []report.USAReport,
) {
	if handler == nil || len(usages) == 0 {
		return
	}
	reports := make([]report.Report, len(usages))
	for i := range usages {
		reports[i] = usages[i]
	}
	handler(report.SessReport{SEID: lSeid, Reports: reports}, identity)
}

func (s *PfcpServer) NotifyTransTimeout(trType TransType, trID string) {
	s.trToCh <- TransactionTimeout{TrType: trType, TrID: trID}
}

func (s *PfcpServer) PopBufPkt(seid uint64, pdrid uint16) ([]byte, bool) {
	return s.dispatcher.PopBufPkt(seid, pdrid)
}

func (s *PfcpServer) sendReqTo(msg message.Message, addr net.Addr) error {
	if !isRequest(msg) {
		return errors.Errorf("sendReqTo: invalid req type(%d)", msg.MessageType())
	}

	txtr := NewTxTransaction(s, addr, s.txSeq)
	// TS 29.244 V17.10.0 §§4.2.2, 4.3.1–2: an IPv6 report destination
	// can be advertised over IPv4. Allocate a local UDP source port on demand.
	if peer, ok := addr.(*net.UDPAddr); ok && peer.IP.To4() == nil {
		if s.reportUDP6 == nil {
			conn, err := net.ListenUDP("udp6", nil)
			if err != nil {
				return errors.Wrap(err, "listen for IPv6 report responses")
			}
			s.reportUDP6 = conn
			s.reportDone = make(chan struct{})
			s.reportWG.Add(1)
			go s.receiver(&s.reportWG, conn, s.reportDone)
		}
		txtr.conn = s.reportUDP6
	}
	s.txSeq++
	s.txTrans[txtr.id] = txtr

	return txtr.send(msg)
}

func (s *PfcpServer) sendRspTo(msg message.Message, addr net.Addr) error {
	if !isResponse(msg) {
		return errors.Errorf("sendRspTo: invalid rsp type(%d)", msg.MessageType())
	}

	// find transaction
	trID := fmt.Sprintf("%s-%d", addr, msg.Sequence())
	rxtr, ok := s.rxTrans[trID]
	if !ok {
		return errors.Errorf("sendRspTo: rxtr(%s) not found", trID)
	}

	return rxtr.send(msg)
}

func (s *PfcpServer) stopTransactions() {
	if s.reportUDP6 != nil {
		close(s.reportDone)
		if err := s.reportUDP6.Close(); err != nil {
			s.log.Errorf("Close IPv6 report socket: %v", err)
		}
		s.reportWG.Wait()
		s.reportUDP6 = nil
	}
	s.stopTrTimers()
}

func (s *PfcpServer) stopTrTimers() {
	for _, tx := range s.txTrans {
		if tx.timer == nil {
			continue
		}
		tx.timer.Stop()
		tx.timer = nil
	}
	for _, rx := range s.rxTrans {
		if rx.timer == nil {
			continue
		}
		rx.timer.Stop()
		rx.timer = nil
	}
}

func isRequest(msg message.Message) bool {
	switch msg.MessageType() {
	case message.MsgTypeHeartbeatRequest:
		return true
	case message.MsgTypePFDManagementRequest:
		return true
	case message.MsgTypeAssociationSetupRequest:
		return true
	case message.MsgTypeAssociationUpdateRequest:
		return true
	case message.MsgTypeAssociationReleaseRequest:
		return true
	case message.MsgTypeNodeReportRequest:
		return true
	case message.MsgTypeSessionSetDeletionRequest:
		return true
	case message.MsgTypeSessionEstablishmentRequest:
		return true
	case message.MsgTypeSessionModificationRequest:
		return true
	case message.MsgTypeSessionDeletionRequest:
		return true
	case message.MsgTypeSessionReportRequest:
		return true
	default:
	}
	return false
}

func isResponse(msg message.Message) bool {
	switch msg.MessageType() {
	case message.MsgTypeHeartbeatResponse:
		return true
	case message.MsgTypePFDManagementResponse:
		return true
	case message.MsgTypeAssociationSetupResponse:
		return true
	case message.MsgTypeAssociationUpdateResponse:
		return true
	case message.MsgTypeAssociationReleaseResponse:
		return true
	case message.MsgTypeNodeReportResponse:
		return true
	case message.MsgTypeSessionSetDeletionResponse:
		return true
	case message.MsgTypeSessionEstablishmentResponse:
		return true
	case message.MsgTypeSessionModificationResponse:
		return true
	case message.MsgTypeSessionDeletionResponse:
		return true
	case message.MsgTypeSessionReportResponse:
		return true
	default:
	}
	return false
}

func setReqSeq(msgtmp message.Message, seq uint32) {
	switch msg := msgtmp.(type) {
	case *message.HeartbeatRequest:
		msg.SetSequenceNumber(seq)
	case *message.PFDManagementRequest:
		msg.SetSequenceNumber(seq)
	case *message.AssociationSetupRequest:
		msg.SetSequenceNumber(seq)
	case *message.AssociationUpdateRequest:
		msg.SetSequenceNumber(seq)
	case *message.AssociationReleaseRequest:
		msg.SetSequenceNumber(seq)
	case *message.NodeReportRequest:
		msg.SetSequenceNumber(seq)
	case *message.SessionSetDeletionRequest:
		msg.SetSequenceNumber(seq)
	case *message.SessionEstablishmentRequest:
		msg.SetSequenceNumber(seq)
	case *message.SessionModificationRequest:
		msg.SetSequenceNumber(seq)
	case *message.SessionDeletionRequest:
		msg.SetSequenceNumber(seq)
	case *sessionReportRequest:
		msg.SetSequenceNumber(seq)
	case *message.SessionReportRequest:
		msg.SetSequenceNumber(seq)
	default:
	}
}

func validatePfcpPacketLength(buf []byte) error {
	// Minimum PFCP message: 8 bytes (header without SEID)
	if len(buf) < 8 {
		return fmt.Errorf("packet too short: %d bytes (minimum 8 bytes required)", len(buf))
	}

	// Read Message Length field (bytes 2-3, big-endian)
	declaredLen := uint16(buf[2])<<8 | uint16(buf[3])

	// Total = 4 bytes (fixed header) + declared message length
	expectedTotalLen := int(declaredLen) + 4

	// Check if declared length matches actual received length
	actualLen := len(buf)
	if actualLen != expectedTotalLen {
		return fmt.Errorf("message length mismatch: header declares %d bytes total, but received %d bytes",
			expectedTotalLen, actualLen)
	}

	return nil
}
