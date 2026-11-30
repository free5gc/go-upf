package pfcp

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/pkg/errors"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
	utilpfcp "github.com/free5gc/util/pfcp"
)

func valueOf[T any](value T, err error) (*T, error) {
	if err != nil {
		return nil, err
	}
	return &value, nil
}

// requireRuleField reports a missing mandatory IE together with its type, as
// TS 29.244 clause 7.2.3.2 requires the Offending IE in the response.
func requireRuleField(name string, ieType uint16, present bool) error {
	if !present {
		return &ruleIEError{
			cause:  ie.CauseMandatoryIEMissing,
			ieType: ieType,
			err:    errors.Wrap(ErrMissingMandatoryIE, name),
		}
	}
	return nil
}

// incorrectRuleField reports a present IE that cannot be decoded.
func incorrectRuleField(i *ie.IE, err error) error {
	if err == nil {
		return nil
	}
	var ieErr *ruleIEError
	if errors.As(err, &ieErr) {
		return err
	}
	return &ruleIEError{
		cause:  ie.CauseMandatoryIEIncorrect,
		ieType: i.Type,
		err:    errors.Wrapf(ErrMissingMandatoryIE, "IE type %d: %v", i.Type, err),
	}
}

// ignoreOptionalField treats a semantically incorrect optional IE as not
// present (TS 29.244 clause 7.6.8). It returns true when the IE must be skipped.
func ignoreOptionalField(i *ie.IE, err error) bool {
	if err == nil {
		return false
	}
	logger.PfcpLog.Warnf("ignore incorrect optional IE type %d: %v", i.Type, err)
	return true
}

func ruleChildren(i *ie.IE, kind uint16) ([]*ie.IE, error) {
	if i == nil {
		return nil, errors.Wrap(ErrMissingMandatoryIE, "nil rule IE")
	}
	if i.Type != kind {
		return nil, fmt.Errorf("unexpected rule IE type %d, expected %d", i.Type, kind)
	}
	var children []*ie.IE
	var err error
	switch kind {
	case ie.CreatePDR:
		children, err = i.CreatePDR()
	case ie.UpdatePDR:
		children, err = i.UpdatePDR()
	case ie.CreateFAR:
		children, err = i.CreateFAR()
	case ie.UpdateFAR:
		children, err = i.UpdateFAR()
	case ie.CreateQER:
		children, err = i.CreateQER()
	case ie.UpdateQER:
		children, err = i.UpdateQER()
	case ie.CreateURR:
		children, err = i.CreateURR()
	case ie.UpdateURR:
		children, err = i.UpdateURR()
	case ie.CreateBAR:
		children, err = i.CreateBAR()
	case ie.UpdateBARWithinSessionModificationRequest:
		children, err = i.UpdateBAR()
	default:
		return nil, fmt.Errorf("unsupported grouped rule IE %d", kind)
	}
	if err != nil {
		return nil, err
	}
	for _, child := range children {
		if child == nil {
			return nil, errors.Wrap(ErrMissingMandatoryIE, "nil child IE")
		}
	}
	return children, nil
}

// setOptional decodes an optional IE, leaving the field unset when it is
// semantically incorrect.
func setOptional[T any](i *ie.IE, field **T, get func() (T, error)) {
	if v, err := get(); !ignoreOptionalField(i, err) {
		*field = &v
	}
}

func cloneIP(ip net.IP) net.IP { return append(net.IP(nil), ip...) }

func parsePDR(i *ie.IE, create bool) (rules.PDRConfig, error) {
	var p rules.PDRConfig
	kind := ie.UpdatePDR
	if create {
		kind = ie.CreatePDR
	}
	children, err := ruleChildren(i, kind)
	if err != nil {
		return p, err
	}
	hasID := false
	for _, x := range children {
		switch x.Type {
		case ie.PDRID:
			p.PDRID, err = x.PDRID()
			hasID = err == nil
		case ie.Precedence:
			p.Precedence, err = valueOf(x.Precedence())
		case ie.PDI:
			p.PDI, err = parsePDI(x)
		case ie.OuterHeaderRemoval:
			p.OuterHeaderRemoval, err = parseOuterHeaderRemoval(x)
		case ie.FARID:
			p.FARID, err = valueOf(x.FARID())
		case ie.QERID:
			v, e := x.QERID()
			if !ignoreOptionalField(x, e) {
				p.QERIDs = append(p.QERIDs, v)
			}
		case ie.URRID:
			v, e := x.URRID()
			if !ignoreOptionalField(x, e) {
				p.URRIDs = append(p.URRIDs, v)
			}
		}
		if err != nil {
			return p, incorrectRuleField(x, err)
		}
	}
	if err = requireRuleField("PDR ID", ie.PDRID, hasID); err != nil {
		return p, err
	}
	if create {
		if err = requireRuleField("Precedence", ie.Precedence, p.Precedence != nil); err != nil {
			return p, err
		}
		if err = requireRuleField("PDI", ie.PDI, p.PDI != nil); err != nil {
			return p, err
		}
	}
	return p, nil
}

func parseOuterHeaderRemoval(i *ie.IE) (*uint8, error) {
	if int(i.Length) != len(i.Payload) {
		return nil, &ruleIEError{
			cause:  ie.CauseInvalidLength,
			ieType: i.Type,
			err:    fmt.Errorf("outer header removal declares length %d, received %d", i.Length, len(i.Payload)),
		}
	}
	description, err := i.OuterHeaderRemovalDescription()
	if err != nil {
		return nil, &ruleIEError{
			cause:  ie.CauseMandatoryIEIncorrect,
			ieType: i.Type,
			err:    fmt.Errorf("outer header removal description: %w", err),
		}
	}
	// TS 29.244 Table 8.2.64-1 Note 7 requires rejecting unknown values.
	if description > 8 {
		return nil, &ruleIEError{
			cause:  ie.CauseMandatoryIEIncorrect,
			ieType: i.Type,
			err:    fmt.Errorf("unknown Outer Header Removal description %d", description),
		}
	}
	return &description, nil
}

func parsePDI(i *ie.IE) (*rules.PDI, error) {
	children, err := i.PDI()
	if err != nil {
		return nil, err
	}
	p := &rules.PDI{}
	hasSource := false
	for _, x := range children {
		if x == nil {
			return nil, errors.Wrap(ErrMissingMandatoryIE, "nil PDI child")
		}
		switch x.Type {
		case ie.SourceInterface:
			p.SourceInterface, err = x.SourceInterface()
			hasSource = err == nil
		case ie.FTEID:
			var v *ie.FTEIDFields
			v, err = x.FTEID()
			if err == nil {
				p.FTEID = &rules.FTEID{
					Flags:       v.Flags,
					TEID:        v.TEID,
					IPv4Address: cloneIP(v.IPv4Address),
					IPv6Address: cloneIP(v.IPv6Address),
					ChooseID:    v.ChooseID,
				}
			}
		case ie.UEIPAddress:
			var v *ie.UEIPAddressFields
			v, err = x.UEIPAddress()
			if err == nil {
				p.UEIPAddress = &rules.UEIPAddress{
					Flags:                    v.Flags,
					IPv4Address:              cloneIP(v.IPv4Address),
					IPv6Address:              cloneIP(v.IPv6Address),
					IPv6PrefixDelegationBits: v.IPv6PrefixDelegationBits,
					IPv6PrefixLength:         v.IPv6PrefixLength,
				}
			}
		case ie.NetworkInstance:
			p.NetworkInstance, err = x.NetworkInstance()
		case ie.SDFFilter:
			var v rules.SDFFilter
			v, err = parseSDFFilter(x)
			if err == nil {
				p.SDFFilters = append(p.SDFFilters, v)
			}
			// ApplicationID was ignored by the existing PDI builder.
		}
		if err != nil {
			return nil, incorrectRuleField(x, err)
		}
	}
	if err = requireRuleField("PDI Source Interface", ie.SourceInterface, hasSource); err != nil {
		return nil, err
	}
	return p, nil
}

func parseSDFFilter(i *ie.IE) (rules.SDFFilter, error) {
	var result rules.SDFFilter
	if len(i.Payload) < 3 {
		return result, errors.New("SDF Filter payload too short")
	}
	if i.Payload[0]&1 != 0 && (len(i.Payload) < 4 || int(binary.BigEndian.Uint16(i.Payload[2:4])) > len(i.Payload)-4) {
		return result, errors.New("SDF Filter flow description length exceeds payload")
	}
	v, err := i.SDFFilter()
	if err != nil {
		return result, err
	}
	if v.HasFD() {
		result.FlowDescription, err = rules.ParseFlowDesc(v.FlowDescription)
		if err != nil {
			return result, err
		}
	}
	if v.HasTTC() {
		result.ToSTrafficClass = &v.ToSTrafficClass
	}
	if v.HasSPI() {
		result.SecurityParameterIndex = &v.SecurityParameterIndex
	}
	if v.HasFL() {
		result.FlowLabel = &v.FlowLabel
	}
	if v.HasBID() {
		result.SDFFilterID = &v.SDFFilterID
	}
	return result, nil
}

func parseFAR(i *ie.IE, create bool) (rules.FARConfig, error) {
	var p rules.FARConfig
	kind := ie.UpdateFAR
	if create {
		kind = ie.CreateFAR
	}
	children, err := ruleChildren(i, kind)
	if err != nil {
		return p, err
	}
	hasID := false
	for _, x := range children {
		switch x.Type {
		case ie.FARID:
			p.FARID, err = x.FARID()
			hasID = err == nil
		case ie.ApplyAction:
			var b []byte
			b, err = x.ApplyAction()
			if err == nil {
				var act report.ApplyAction
				err = act.Unmarshal(b)
				p.ApplyAction = &act.Flags
			}
		case ie.ForwardingParameters:
			if create {
				p.ForwardingParameters, err = parseForwardingParameters(x, true)
			}
		case ie.UpdateForwardingParameters:
			if !create {
				p.ForwardingParameters, err = parseForwardingParameters(x, false)
			}
		case ie.BARID:
			p.BARID, err = valueOf(x.BARID())
		}
		if err != nil {
			return p, incorrectRuleField(x, err)
		}
	}
	if err = requireRuleField("FAR ID", ie.FARID, hasID); err != nil {
		return p, err
	}
	if create {
		err = requireRuleField("Apply Action", ie.ApplyAction, p.ApplyAction != nil)
	}
	return p, err
}

func parseForwardingParameters(i *ie.IE, create bool) (*rules.ForwardingParameters, error) {
	var children []*ie.IE
	var err error
	if create {
		children, err = i.ForwardingParameters()
	} else {
		children, err = i.UpdateForwardingParameters()
	}
	if err != nil {
		return nil, err
	}
	p := &rules.ForwardingParameters{}
	for _, x := range children {
		if x == nil {
			return nil, errors.Wrap(ErrMissingMandatoryIE, "nil Forwarding Parameters child")
		}
		switch x.Type {
		case ie.DestinationInterface:
			p.DestinationInterface, err = valueOf(x.DestinationInterface())
		case ie.NetworkInstance:
			p.NetworkInstance, err = valueOf(x.NetworkInstance())
		case ie.ForwardingPolicy:
			p.ForwardingPolicy, err = valueOf(x.ForwardingPolicyIdentifier())
		case ie.PFCPSMReqFlags:
			p.SMRequestFlags, err = valueOf(x.PFCPSMReqFlags())
		case ie.OuterHeaderCreation:
			var v *utilpfcp.OuterHeaderCreationFields
			v, err = utilpfcp.ParseOuterHeaderCreation(x.Payload)
			if err == nil {
				p.OuterHeaderCreation = &rules.OuterHeaderCreation{
					Description: v.OuterHeaderCreationDescription,
					IPv4Address: cloneIP(v.IPv4Address),
					IPv6Address: cloneIP(v.IPv6Address),
					PortNumber:  v.PortNumber,
					CTag:        v.CTag,
					STag:        v.STag,
				}
				if v.HasTEID() {
					p.OuterHeaderCreation.TEID = &v.TEID
				}
			}
		}
		if err != nil {
			return nil, incorrectRuleField(x, err)
		}
	}
	if create {
		err = requireRuleField("Forwarding Parameters Destination Interface",
			ie.DestinationInterface, p.DestinationInterface != nil)
	}
	return p, err
}

func parseQER(i *ie.IE, create bool) (rules.QERConfig, error) {
	var p rules.QERConfig
	kind := ie.UpdateQER
	if create {
		kind = ie.CreateQER
	}
	children, err := ruleChildren(i, kind)
	if err != nil {
		return p, err
	}
	hasID := false
	for _, x := range children {
		switch x.Type {
		case ie.QERID:
			p.QERID, err = x.QERID()
			hasID = err == nil
		case ie.QERCorrelationID:
			setOptional(x, &p.CorrelationID, x.QERCorrelationID)
		case ie.GateStatus:
			var v uint8
			v, err = x.GateStatus()
			if err == nil {
				// TS 29.244 clause 8.2.7: the spare values 2 and 3 shall be
				// interpreted as 1 (CLOSED).
				gs := &rules.GateStatus{Uplink: (v >> 2) & 3, Downlink: v & 3}
				if gs.Uplink > ie.GateStatusClosed {
					gs.Uplink = ie.GateStatusClosed
				}
				if gs.Downlink > ie.GateStatusClosed {
					gs.Downlink = ie.GateStatusClosed
				}
				p.GateStatus = gs
			}
		case ie.MBR:
			if v, e := parseBitRates(x); !ignoreOptionalField(x, e) {
				p.MBR = v
			}
		case ie.GBR:
			if v, e := parseBitRates(x); !ignoreOptionalField(x, e) {
				p.GBR = v
			}
		case ie.QFI:
			v, e := x.QFI()
			// Bits 6-8 are spare; QFI 0 is not a valid 5G QoS flow.
			v &= 0x3f
			if e == nil && v == 0 {
				e = errors.New("QFI 0 is not valid")
			}
			if !ignoreOptionalField(x, e) {
				p.QFI = &v
			}
		case ie.RQI:
			setOptional(x, &p.RQI, x.RQI)
		case ie.PagingPolicyIndicator:
			setOptional(x, &p.PagingPolicyIndicator, x.PagingPolicyIndicator)
		}
		if err != nil {
			return p, incorrectRuleField(x, err)
		}
	}
	if err = requireRuleField("QER ID", ie.QERID, hasID); err != nil {
		return p, err
	}
	if create {
		err = requireRuleField("Gate Status", ie.GateStatus, p.GateStatus != nil)
	}
	return p, err
}

func parseBitRates(i *ie.IE) (*rules.DirectionalBitRate, error) {
	var b []byte
	var err error
	if i.Type == ie.MBR {
		b, err = i.MBR()
	} else {
		b, err = i.GBR()
	}
	if err != nil {
		return nil, err
	}
	if len(b) < 10 {
		return nil, errors.New("bit rate requires two 40-bit values")
	}
	read := func(v []byte) uint64 { return uint64(v[0])<<32 | uint64(binary.BigEndian.Uint32(v[1:5])) }
	return &rules.DirectionalBitRate{UplinkBps: read(b[:5]) * 1000, DownlinkBps: read(b[5:10]) * 1000}, nil
}

func parseURR(i *ie.IE, create bool) (rules.URRConfig, error) {
	var p rules.URRConfig
	kind := ie.UpdateURR
	if create {
		kind = ie.CreateURR
	}
	children, err := ruleChildren(i, kind)
	if err != nil {
		return p, err
	}
	hasID := false
	for _, x := range children {
		switch x.Type {
		case ie.URRID:
			p.URRID, err = x.URRID()
			hasID = err == nil
		case ie.MeasurementMethod:
			p.MeasureMethod, err = valueOf(x.MeasurementMethod())
		case ie.MeasurementInformation:
			v, e := x.MeasurementInformation()
			if !ignoreOptionalField(x, e) {
				value := uint64(v)
				p.MeasureInformation = &value
			}
		case ie.MeasurementPeriod:
			p.MeasurePeriod, err = valueOf(x.MeasurementPeriod())
			if err == nil && *p.MeasurePeriod <= 0 {
				err = errors.New("invalid measurement period")
			}
		case ie.ReportingTriggers:
			var b []byte
			b, err = x.ReportingTriggers()
			if err == nil {
				var trigger report.ReportingTrigger
				err = trigger.Unmarshal(b)
				p.ReportingTriggers = &trigger.Flags
			}
		case ie.VolumeThreshold:
			v, e := x.VolumeThreshold()
			if !ignoreOptionalField(x, e) {
				p.VolumeThreshold = &rules.Volume{
					Flags:    v.Flags,
					Total:    v.TotalVolume,
					Uplink:   v.UplinkVolume,
					Downlink: v.DownlinkVolume,
				}
			}
		case ie.VolumeQuota:
			v, e := x.VolumeQuota()
			if !ignoreOptionalField(x, e) {
				p.VolumeQuota = &rules.Volume{
					Flags:    v.Flags,
					Total:    v.TotalVolume,
					Uplink:   v.UplinkVolume,
					Downlink: v.DownlinkVolume,
				}
			}
		}
		if err != nil {
			return p, incorrectRuleField(x, err)
		}
	}
	if err = requireRuleField("URR ID", ie.URRID, hasID); err != nil {
		return p, err
	}
	if create {
		if err = requireRuleField("Measurement Method", ie.MeasurementMethod, p.MeasureMethod != nil); err != nil {
			return p, err
		}
		if err = requireRuleField("Reporting Triggers", ie.ReportingTriggers, p.ReportingTriggers != nil); err != nil {
			return p, err
		}
		if *p.ReportingTriggers&report.RPT_TRIG_PERIO != 0 && (p.MeasurePeriod == nil || *p.MeasurePeriod <= 0) {
			return p, &ruleIEError{
				cause:  ie.CauseConditionalIEMissing,
				ieType: ie.MeasurementPeriod,
				err:    errors.Wrap(ErrMissingConditionalIE, "Measurement Period required by PERIO trigger"),
			}
		}
	}
	return p, nil
}

func parseBAR(i *ie.IE, create bool) (rules.BARConfig, error) {
	var p rules.BARConfig
	kind := ie.UpdateBARWithinSessionModificationRequest
	if create {
		kind = ie.CreateBAR
	}
	children, err := ruleChildren(i, kind)
	if err != nil {
		return p, err
	}
	hasID := false
	for _, x := range children {
		switch x.Type {
		case ie.BARID:
			p.BARID, err = x.BARID()
			hasID = err == nil
		case ie.DownlinkDataNotificationDelay:
			setOptional(x, &p.DownlinkDataNotificationDelay, x.DownlinkDataNotificationDelay)
		case ie.SuggestedBufferingPacketsCount:
			v, e := x.SuggestedBufferingPacketsCount()
			if !ignoreOptionalField(x, e) {
				value := uint16(v)
				p.SuggestedBufferingPacketsCount = &value
			}
		}
		if err != nil {
			return p, incorrectRuleField(x, err)
		}
	}
	return p, requireRuleField("BAR ID", ie.BARID, hasID)
}

func parseCreatePDR(i *ie.IE) (rules.PDRConfig, error) { return parsePDR(i, true) }
func parseUpdatePDR(i *ie.IE) (rules.PDRPatch, error) {
	p, err := parsePDR(i, false)
	return rules.PDRPatch(p), err
}

func parseCreateFAR(i *ie.IE) (rules.FARConfig, error) { return parseFAR(i, true) }
func parseUpdateFAR(i *ie.IE) (rules.FARPatch, error) {
	p, err := parseFAR(i, false)
	return rules.FARPatch(p), err
}

func parseCreateQER(i *ie.IE) (rules.QERConfig, error) { return parseQER(i, true) }
func parseUpdateQER(i *ie.IE) (rules.QERPatch, error) {
	p, err := parseQER(i, false)
	return rules.QERPatch(p), err
}

func parseCreateURR(i *ie.IE) (rules.URRConfig, error) { return parseURR(i, true) }
func parseUpdateURR(i *ie.IE) (rules.URRPatch, error) {
	p, err := parseURR(i, false)
	return rules.URRPatch(p), err
}

func parseCreateBAR(i *ie.IE) (rules.BARConfig, error) { return parseBAR(i, true) }
func parseUpdateBAR(i *ie.IE) (rules.BARPatch, error) {
	p, err := parseBAR(i, false)
	return rules.BARPatch(p), err
}
