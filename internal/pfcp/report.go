package pfcp

import (
	"net"

	"github.com/pkg/errors"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/pkg/factory"
)

// The existing TX transaction retains this context until response or timeout.
// Binding the request to its Session prevents a late response from deleting a
// new Session that happens to reuse the same SEIDs.
type sessionReportRequest struct {
	*message.SessionReportRequest
	session *Session
}

func (d *Dispatcher) PopBufPkt(seid uint64, pdrid uint16) ([]byte, bool) {
	sess, err := d.node.Session(seid)
	if err != nil {
		d.log.Errorln(err)
		return nil, false
	}
	return sess.Pop(pdrid)
}

// TS 29.244 V17.10.0 §§4.2.2, 4.3.2: send requests to the session's
// advertised destination on UDP 8805, independent of the request source port.
func (s *Session) reportAddr() *net.UDPAddr {
	if s.reportIP != nil {
		return &net.UDPAddr{IP: s.reportIP, Port: factory.UpfPfcpDefaultPort}
	}
	// Locally created sessions without a CP F-SEID use the bound peer IP.
	peer, ok := s.association.peerAddr.(*net.UDPAddr)
	if !ok || peer == nil || len(peer.IP) == 0 {
		return nil
	}
	return &net.UDPAddr{IP: peer.IP, Zone: peer.Zone, Port: factory.UpfPfcpDefaultPort}
}

func (d *Dispatcher) ServeReport(sr *report.SessReport) {
	d.log.Debugf("ServeReport: SEID(%#x)", sr.SEID)
	sess, err := d.node.Session(sr.SEID)
	if err != nil {
		d.log.Errorln(err)
		return
	}

	if sess.closing {
		active, ok := d.node.Association(sess.association.PeerNodeID)
		if !ok || active != sess.association {
			return
		}
	}

	addr := sess.reportAddr()
	if addr == nil {
		return
	}

	var usars []report.USAReport
	for _, rpt := range sr.Reports {
		switch r := rpt.(type) {
		case report.DLDReport:
			if sess.closing {
				continue
			}
			d.log.Debugf("ServeReport: SEID(%#x), type(%s)", sr.SEID, r.Type())
			if r.Action&report.APPLY_ACT_BUFF != 0 && sess.serveLatePacket(r) {
				continue
			}
			if r.Action&report.APPLY_ACT_BUFF != 0 && len(r.BufPkt) > 0 {
				sess.Push(r.PDRID, r.BufPkt)
			}
			if r.Action&report.APPLY_ACT_NOCP == 0 {
				return
			}
			err := d.serveDLDReport(addr, sr.SEID, r.PDRID)
			if err != nil {
				d.log.Errorln(err)
			}
		case report.USAReport:
			d.log.Debugf("ServeReport: SEID(%#x), type(%s)", sr.SEID, r.Type())
			usars = append(usars, r)
		default:
			d.log.Warnf("Unsupported Report: SEID(%#x), type(%d)", sr.SEID, rpt.Type())
		}
	}

	if len(usars) > 0 {
		err := d.serveUSAReport(addr, sr.SEID, usars)
		if err != nil {
			d.log.Errorln(err)
		}
	}
}

// serveLatePacket handles a packet that the kernel buffered before a modification that the event loop served first,
// and reports whether it did. If the PDR's FAR no longer buffers, the packet is forwarded or dropped at once: stored,
// it would wait for the FAR to buffer and stop again (TS 29.244 clause 5.2.4.2). That of a removed PDR is dropped.
// The CP function needs no Downlink Data Report for either.
func (s *Session) serveLatePacket(r report.DLDReport) bool {
	pdr := s.PDRIDs[r.PDRID]
	if pdr == nil {
		s.log.Debugf("drop bufPkt of removed PDR[%#x]", r.PDRID)
		return true
	}
	if pdr.FARID == nil {
		return false
	}
	far := s.FARIDs[*pdr.FARID]
	if far == nil || far.ApplyAction == nil || *far.ApplyAction&report.APPLY_ACT_BUFF != 0 {
		return false
	}
	if len(r.BufPkt) > 0 {
		s.Push(r.PDRID, r.BufPkt)
		s.datapath.ReleaseBuffered(*pdr.FARID, r.PDRID)
	}
	return true
}

func (d *Dispatcher) serveDLDReport(addr net.Addr, lSeid uint64, pdrid uint16) error {
	d.log.Infoln("serveDLDReport")

	sess, err := d.node.Session(lSeid)
	if err != nil {
		return errors.Wrap(err, "serveDLDReport")
	}

	req := message.NewSessionReportRequest(
		0,
		0,
		sess.RemoteID,
		0,
		0,
		ie.NewReportType(0, 0, 0, 1),
		ie.NewDownlinkDataReport(
			ie.NewPDRID(pdrid),
			/*
				ie.NewDownlinkDataServiceInformation(
					true,
					true,
					ppi,
					qfi,
				),
			*/
		),
	)

	err = d.transport.sendReqTo(&sessionReportRequest{SessionReportRequest: req, session: sess}, addr)
	return errors.Wrap(err, "serveDLDReport")
}

func (d *Dispatcher) serveUSAReport(addr net.Addr, lSeid uint64, usars []report.USAReport) error {
	d.log.Infoln("serveUSAReport")

	sess, err := d.node.Session(lSeid)
	if err != nil {
		return errors.Wrap(err, "serveUSAReport")
	}

	return d.sendUSAReport(addr, sess, usars)
}

// sendUSAReport also accepts a just-cleaned Session retained by the retry caller.
func (d *Dispatcher) sendUSAReport(addr net.Addr, sess *Session, usars []report.USAReport) error {
	req := message.NewSessionReportRequest(
		0,
		0,
		sess.RemoteID,
		0,
		0,
		ie.NewReportType(0, 0, 1, 0),
	)
	for _, r := range usars {
		urrInfo, ok := sess.URRIDs[r.URRID]
		if !ok {
			sess.log.Warnf("serveUSAReport: URRInfo[%#x] not found", r.URRID)
			continue
		}
		r.URSEQN = sess.URRSeq(r.URRID)
		req.UsageReport = append(req.UsageReport,
			ie.NewUsageReportWithinSessionReportRequest(
				r.IEsWithinSessReportReq(
					urrInfo.measurementMethod(), urrInfo.measurementInformation())...,
			))
	}

	err := d.transport.sendReqTo(&sessionReportRequest{SessionReportRequest: req, session: sess}, addr)
	return errors.Wrap(err, "serveUSAReport")
}

func measurementMethodFromBits(value uint8) report.MeasureMethod {
	return report.MeasureMethod{
		DURAT: value&0x01 != 0,
		VOLUM: value&0x02 != 0,
		EVENT: value&0x04 != 0,
	}
}

func measurementInformationFromBits(value uint64) report.MeasureInformation {
	return report.MeasureInformation{
		MBQE: value&0x01 != 0,
		INAM: value&0x02 != 0,
		RADI: value&0x04 != 0,
		ISTM: value&0x08 != 0,
		MNOP: value&0x10 != 0,
	}
}

func (info *URRInfo) measurementMethod() report.MeasureMethod {
	if info.Config.MeasureMethod == nil {
		return report.MeasureMethod{}
	}
	return measurementMethodFromBits(*info.Config.MeasureMethod)
}

func (info *URRInfo) measurementInformation() report.MeasureInformation {
	if info.Config.MeasureInformation == nil {
		return report.MeasureInformation{}
	}
	return measurementInformationFromBits(*info.Config.MeasureInformation)
}
