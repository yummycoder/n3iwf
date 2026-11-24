package message

import (
	"encoding/binary"

	"github.com/free5gc/aper"
	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapConvert"
	"github.com/free5gc/ngap/ngapType"
)

// MN role swap: NGAP the N3IWF sends when it takes or keeps the master role
// of an MN-anchored SN UE.

// SwapTunnel is one GTP-U tunnel endpoint (TEID + IPv4 address).
type SwapTunnel struct {
	TEID uint32
	Addr string
}

func gtpTunnel(t SwapTunnel) ngapType.UPTransportLayerInformation {
	teid := make([]byte, 4)
	binary.BigEndian.PutUint32(teid, t.TEID)
	return ngapType.UPTransportLayerInformation{
		Present: ngapType.UPTransportLayerInformationPresentGTPTunnel,
		GTPTunnel: &ngapType.GTPTunnel{
			TransportLayerAddress: ngapConvert.IPAddressToNgap(t.Addr, ""),
			GTPTEID:               ngapType.GTPTEID{Value: teid},
		},
	}
}

func qosFlowPerTNL(t SwapTunnel, qfis []uint8) ngapType.QosFlowPerTNLInformation {
	info := ngapType.QosFlowPerTNLInformation{UPTransportLayerInformation: gtpTunnel(t)}
	for _, q := range qfis {
		info.AssociatedQosFlowList.List = append(info.AssociatedQosFlowList.List,
			ngapType.AssociatedQosFlowItem{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: int64(q)}})
	}
	return info
}

// BuildMnSwapPathSwitchRequestTransfer: primary DL = this N3IWF's leg; when
// dc != nil the NR-DC extension (AdditionalDLQosFlowPerTNLInformation, id
// 155) carries the leg that stays secondary (the old gNB master).
func BuildMnSwapPathSwitchRequestTransfer(primary SwapTunnel, dc *SwapTunnel, qfis []uint8) ([]byte, error) {
	if len(qfis) == 0 {
		qfis = []uint8{1}
	}
	var t ngapType.PathSwitchRequestTransfer
	t.DLNGUUPTNLInformation = gtpTunnel(primary)
	for _, q := range qfis {
		t.QosFlowAcceptedList.List = append(t.QosFlowAcceptedList.List,
			ngapType.QosFlowAcceptedItem{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: int64(q)}})
	}
	if dc != nil {
		list := &ngapType.QosFlowPerTNLInformationList{
			List: []ngapType.QosFlowPerTNLInformationItem{{QosFlowPerTNLInformation: qosFlowPerTNL(*dc, qfis)}},
		}
		t.IEExtensions = &ngapType.ProtocolExtensionContainerPathSwitchRequestTransferExtIEs{
			List: []ngapType.PathSwitchRequestTransferExtIEs{{
				Id:          ngapType.ProtocolExtensionID{Value: ngapType.ProtocolIEIDAdditionalDLQosFlowPerTNLInformation},
				Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
				ExtensionValue: ngapType.PathSwitchRequestTransferExtIEsExtensionValue{
					Present:                              ngapType.PathSwitchRequestTransferExtIEsPresentAdditionalDLQosFlowPerTNLInformation,
					AdditionalDLQosFlowPerTNLInformation: list,
				},
			}},
		}
	}
	return aper.MarshalWithParams(t, "valueExt")
}

func fullAlgBits() aper.BitString {
	return aper.BitString{Bytes: []byte{0xff, 0xff}, BitLength: 16}
}

// BuildMnSwapPathSwitchRequest builds a PathSwitchRequest for ranUe (the new
// UE-associated NG connection of this N3IWF) toward the UE's AMF context
// sourceAmfUeNgapId.
func BuildMnSwapPathSwitchRequest(
	ranUe n3iwf_context.RanUe, sourceAmfUeNgapId int64, pduSessionId int64, transfer []byte,
) ([]byte, error) {
	ranUeCtx := ranUe.GetSharedCtx()
	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodePathSwitchRequest
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentPathSwitchRequest
	im.Value.PathSwitchRequest = new(ngapType.PathSwitchRequest)
	ies := &im.Value.PathSwitchRequest.ProtocolIEs

	{
		ie := ngapType.PathSwitchRequestIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
		ie.Criticality.Value = ngapType.CriticalityPresentReject
		ie.Value.Present = ngapType.PathSwitchRequestIEsPresentRANUENGAPID
		ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeCtx.RanUeNgapId}
		ies.List = append(ies.List, ie)
	}
	{
		ie := ngapType.PathSwitchRequestIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDSourceAMFUENGAPID
		ie.Criticality.Value = ngapType.CriticalityPresentReject
		ie.Value.Present = ngapType.PathSwitchRequestIEsPresentSourceAMFUENGAPID
		ie.Value.SourceAMFUENGAPID = &ngapType.AMFUENGAPID{Value: sourceAmfUeNgapId}
		ies.List = append(ies.List, ie)
	}
	{
		ie := ngapType.PathSwitchRequestIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
		ie.Criticality.Value = ngapType.CriticalityPresentIgnore
		ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUserLocationInformation
		ie.Value.UserLocationInformation = ranUe.GetUserLocationInformation()
		ies.List = append(ies.List, ie)
	}
	{
		ie := ngapType.PathSwitchRequestIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDUESecurityCapabilities
		ie.Criticality.Value = ngapType.CriticalityPresentIgnore
		ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUESecurityCapabilities
		ie.Value.UESecurityCapabilities = &ngapType.UESecurityCapabilities{}
		c := ie.Value.UESecurityCapabilities
		c.NRencryptionAlgorithms.Value = fullAlgBits()
		c.NRintegrityProtectionAlgorithms.Value = fullAlgBits()
		c.EUTRAencryptionAlgorithms.Value = fullAlgBits()
		c.EUTRAintegrityProtectionAlgorithms.Value = fullAlgBits()
		ies.List = append(ies.List, ie)
	}
	{
		ie := ngapType.PathSwitchRequestIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList
		ie.Criticality.Value = ngapType.CriticalityPresentReject
		ie.Value.Present = ngapType.PathSwitchRequestIEsPresentPDUSessionResourceToBeSwitchedDLList
		ie.Value.PDUSessionResourceToBeSwitchedDLList = &ngapType.PDUSessionResourceToBeSwitchedDLList{
			List: []ngapType.PDUSessionResourceToBeSwitchedDLItem{{
				PDUSessionID:              ngapType.PDUSessionID{Value: pduSessionId},
				PathSwitchRequestTransfer: aper.OctetString(transfer),
			}},
		}
		ies.List = append(ies.List, ie)
	}
	return ngap.Encoder(pdu)
}

// BuildMnSwapDcReleaseItem builds the Modify Indication item the new master
// sends to remove the secondary leg: the indication carries only this
// N3IWF's own DL tunnel and no DC extension (SMF: NR-DC active + no ext =
// DC release).
func BuildMnSwapDcReleaseItem(pduSessionId int64, own SwapTunnel, qfis []uint8) (
	ngapType.PDUSessionResourceModifyItemModInd, error,
) {
	if len(qfis) == 0 {
		qfis = []uint8{1}
	}
	t := ngapType.PDUSessionResourceModifyIndicationTransfer{
		DLQosFlowPerTNLInformation: qosFlowPerTNL(own, qfis),
	}
	buf, err := aper.MarshalWithParams(t, "valueExt")
	if err != nil {
		return ngapType.PDUSessionResourceModifyItemModInd{}, err
	}
	return ngapType.PDUSessionResourceModifyItemModInd{
		PDUSessionID: ngapType.PDUSessionID{Value: pduSessionId},
		PDUSessionResourceModifyIndicationTransfer: aper.OctetString(buf),
	}, nil
}

// SendMnSwapPathSwitchRequest sends a built PathSwitchRequest to the UE's AMF.
func SendMnSwapPathSwitchRequest(ranUe n3iwf_context.RanUe, pkt []byte) bool {
	ok, _ := SendToAmf(ranUe.GetSharedCtx().AMF, pkt)
	return ok
}
