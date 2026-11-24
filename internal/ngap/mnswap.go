package ngap

import (
	"fmt"
	"net"

	"github.com/free5gc/aper"
	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/n3iwf/internal/logger"
	"github.com/free5gc/n3iwf/internal/ngap/message"
	"github.com/free5gc/ngap/ngapType"
)

// NGAP handling for UE-associated NG connections created by the MN role swap
// (N3IWFRanUe.MnSwap != nil). See internal/context/mnswap.go.

func gtpTEID(info *ngapType.UPTransportLayerInformation) []byte {
	if info == nil || info.Present != ngapType.UPTransportLayerInformationPresentGTPTunnel || info.GTPTunnel == nil {
		return nil
	}
	return info.GTPTunnel.GTPTEID.Value
}

// HandlePathSwitchRequestAcknowledge delivers the UL tunnels to the waiting
// swap: the primary UL TEID and, when NR-DC stays active, the DC UL TEID.
func (s *Server) HandlePathSwitchRequestAcknowledge(pdu *ngapType.NGAPPDU) {
	ngapLog := logger.NgapLog
	ngapLog.Infoln("Handle Path Switch Request Acknowledge")
	so := pdu.SuccessfulOutcome
	if so == nil || so.Value.PathSwitchRequestAcknowledge == nil {
		ngapLog.Errorln("PathSwitchRequestAcknowledge is nil")
		return
	}
	var ranUeNgapId int64 = -1
	res := n3iwf_context.PathSwitchResult{Acked: true}
	for _, ie := range so.Value.PathSwitchRequestAcknowledge.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRANUENGAPID:
			if ie.Value.RANUENGAPID != nil {
				ranUeNgapId = ie.Value.RANUENGAPID.Value
			}
		case ngapType.ProtocolIEIDPDUSessionResourceSwitchedList:
			l := ie.Value.PDUSessionResourceSwitchedList
			if l == nil || len(l.List) == 0 {
				continue
			}
			var t ngapType.PathSwitchRequestAcknowledgeTransfer
			if err := aper.UnmarshalWithParams(l.List[0].PathSwitchRequestAcknowledgeTransfer, &t, "valueExt"); err != nil {
				res.Err = fmt.Errorf("decode PathSwitchRequestAcknowledgeTransfer: %w", err)
				continue
			}
			res.ULPrimaryTEID = gtpTEID(t.ULNGUUPTNLInformation)
			if t.IEExtensions != nil {
				for _, ext := range t.IEExtensions.List {
					v := ext.ExtensionValue.AdditionalNGUUPTNLInformation
					if ext.Id.Value == ngapType.ProtocolIEIDAdditionalNGUUPTNLInformation && v != nil && len(v.List) > 0 {
						res.ULDcTEID = gtpTEID(&v.List[0].ULNGUUPTNLInformation)
					}
				}
			}
		}
	}
	if res.Err == nil && len(res.ULPrimaryTEID) != 4 {
		res.Err = fmt.Errorf("PathSwitchRequestAcknowledge without a UL tunnel")
	}
	if !n3iwf_context.DeliverPathSwitch(ranUeNgapId, res) {
		ngapLog.Warnf("PathSwitchRequestAcknowledge for RAN UE NGAP ID %d: no waiting role swap", ranUeNgapId)
	}
}

// HandlePathSwitchRequestFailure delivers the AMF's rejection.
func (s *Server) HandlePathSwitchRequestFailure(pdu *ngapType.NGAPPDU) {
	ngapLog := logger.NgapLog
	ngapLog.Warnln("Handle Path Switch Request Failure")
	uo := pdu.UnsuccessfulOutcome
	if uo == nil || uo.Value.PathSwitchRequestFailure == nil {
		return
	}
	for _, ie := range uo.Value.PathSwitchRequestFailure.ProtocolIEs.List {
		if ie.Id.Value == ngapType.ProtocolIEIDRANUENGAPID && ie.Value.RANUENGAPID != nil {
			n3iwf_context.DeliverPathSwitch(ie.Value.RANUENGAPID.Value,
				n3iwf_context.PathSwitchResult{Err: fmt.Errorf("PathSwitchRequestFailure from AMF")})
			return
		}
	}
}

// mnSwapModifyConfirm consumes a PDU Session Resource Modify Confirm that
// answers a role-swap indication (DC release sent by the N3IWF as master).
// It returns true when the message belonged to a role-swap UE.
func (s *Server) mnSwapModifyConfirm(pdu *ngapType.NGAPPDU) bool {
	so := pdu.SuccessfulOutcome
	if so == nil || so.Value.PDUSessionResourceModifyConfirm == nil {
		return false
	}
	var ranUeNgapId int64 = -1
	var res n3iwf_context.ModifyConfirmResult
	failed := false
	for _, ie := range so.Value.PDUSessionResourceModifyConfirm.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRANUENGAPID:
			if ie.Value.RANUENGAPID != nil {
				ranUeNgapId = ie.Value.RANUENGAPID.Value
			}
		case ngapType.ProtocolIEIDPDUSessionResourceModifyListModCfm:
			l := ie.Value.PDUSessionResourceModifyListModCfm
			if l != nil && len(l.List) > 0 {
				var t ngapType.PDUSessionResourceModifyConfirmTransfer
				if err := aper.UnmarshalWithParams(l.List[0].PDUSessionResourceModifyConfirmTransfer, &t, "valueExt"); err == nil {
					res.ULTEID = gtpTEID(&t.ULNGUUPTNLInformation)
				}
			}
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToModifyListModCfm:
			if ie.Value.PDUSessionResourceFailedToModifyListModCfm != nil &&
				len(ie.Value.PDUSessionResourceFailedToModifyListModCfm.List) > 0 {
				failed = true
			}
		}
	}
	ranUe, ok := s.Context().RanUePoolLoad(ranUeNgapId)
	if !ok {
		return false
	}
	ue, ok := ranUe.(*n3iwf_context.N3IWFRanUe)
	if !ok || ue.MnSwap == nil {
		return false
	}
	if failed {
		res.Err = fmt.Errorf("PDU Session Resource Modify failed at the core")
	}
	if !n3iwf_context.DeliverModifyConfirm(ranUeNgapId, res) {
		logger.NgapLog.Warnf("Modify Confirm for role-swap UE %d: no waiter", ranUeNgapId)
	}
	return true
}

// mnSwapDownlinkNAS relays a DL NAS PDU to the UE's N1 relay connection.
// Returns true when ranUe is a role-swap UE (handled here).
func mnSwapDownlinkNAS(ue *n3iwf_context.N3IWFRanUe, nasPdu []byte) bool {
	st := ue.MnSwap
	if st == nil {
		return false
	}
	st.Mu.Lock()
	conn := st.Relay
	current := st.RanUe == ue
	st.Mu.Unlock()
	if !current {
		logger.NgapLog.Warnf("Role-swap UE %s: DL NAS for a stale NG connection %d dropped", st.Supi, ue.RanUeNgapId)
		return true
	}
	if conn == nil {
		logger.NgapLog.Warnf("Role-swap UE %s: DL NAS dropped, no N1 relay connection", st.Supi)
		return true
	}
	if _, err := conn.Write(nasPdu); err != nil {
		logger.NgapLog.Errorf("Role-swap UE %s: DL NAS write: %v", st.Supi, err)
	} else {
		logger.NgapLog.Infof("Role-swap UE %s: DL NAS (%d bytes) relayed to UE", st.Supi, len(nasPdu))
	}
	return true
}

// mnSwapContextRelease answers a UE Context Release Command for a role-swap
// UE: release only the UE-associated NG connection. The IKE SA, child SAs and
// the n3iwf-up session stay (they belong to the MN-anchored SN leg, which is
// torn down by IKE, not by NGAP).
func (s *Server) mnSwapContextRelease(ue *n3iwf_context.N3IWFRanUe) bool {
	st := ue.MnSwap
	if st == nil {
		return false
	}
	message.SendUEContextReleaseComplete(ue, nil)
	if v, ok := n3iwf_context.SwapBackDone.Load(ue.RanUeNgapId); ok {
		select {
		case v.(chan struct{}) <- struct{}{}:
		default:
		}
	}
	var relay net.Conn
	st.Mu.Lock()
	if st.RanUe == ue { // only the live NG connection owns the relay
		st.RanUe = nil
		st.Role = n3iwf_context.MnSwapRoleSN
		relay = st.Relay
		st.Relay = nil
	}
	st.Mu.Unlock()
	s.Context().DeleteRanUe(ue.RanUeNgapId)
	if relay != nil {
		_ = relay.Close()
	}
	logger.NgapLog.Infof("Role-swap UE %s: UE-associated NG connection released (IKE and user plane kept)", st.Supi)
	return true
}
