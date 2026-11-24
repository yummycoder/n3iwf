package message

import (
	"encoding/binary"
	"testing"

	"github.com/free5gc/aper"
	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapConvert"
	"github.com/free5gc/ngap/ngapType"
)

func TestMnSwapPathSwitchRequestRoundTrip(t *testing.T) {
	own := SwapTunnel{TEID: 7, Addr: "192.168.4.1"}
	old := SwapTunnel{TEID: 0x01020304, Addr: "192.168.6.2"}
	transfer, err := BuildMnSwapPathSwitchRequestTransfer(own, &old, []uint8{1})
	if err != nil {
		t.Fatalf("build transfer: %v", err)
	}
	var tr ngapType.PathSwitchRequestTransfer
	if err := aper.UnmarshalWithParams(transfer, &tr, "valueExt"); err != nil {
		t.Fatalf("decode transfer: %v", err)
	}
	if got := binary.BigEndian.Uint32(tr.DLNGUUPTNLInformation.GTPTunnel.GTPTEID.Value); got != own.TEID {
		t.Fatalf("primary TEID %d, want %d", got, own.TEID)
	}
	if ip, _ := ngapConvert.IPAddressToString(tr.DLNGUUPTNLInformation.GTPTunnel.TransportLayerAddress); ip != own.Addr {
		t.Fatalf("primary addr %s", ip)
	}
	if tr.IEExtensions == nil || len(tr.IEExtensions.List) != 1 {
		t.Fatalf("missing DC extension")
	}
	ext := tr.IEExtensions.List[0]
	if ext.Id.Value != ngapType.ProtocolIEIDAdditionalDLQosFlowPerTNLInformation {
		t.Fatalf("ext id %d", ext.Id.Value)
	}
	dc := ext.ExtensionValue.AdditionalDLQosFlowPerTNLInformation.List[0].QosFlowPerTNLInformation
	if got := binary.BigEndian.Uint32(dc.UPTransportLayerInformation.GTPTunnel.GTPTEID.Value); got != old.TEID {
		t.Fatalf("DC TEID %x", got)
	}
	if len(dc.AssociatedQosFlowList.List) != 1 || dc.AssociatedQosFlowList.List[0].QosFlowIdentifier.Value != 1 {
		t.Fatalf("DC QFIs %+v", dc.AssociatedQosFlowList)
	}

	// without DC leg: no extension
	plain, err := BuildMnSwapPathSwitchRequestTransfer(own, nil, nil)
	if err != nil {
		t.Fatalf("build plain transfer: %v", err)
	}
	var tp ngapType.PathSwitchRequestTransfer
	if err := aper.UnmarshalWithParams(plain, &tp, "valueExt"); err != nil || tp.IEExtensions != nil {
		t.Fatalf("plain transfer: err %v ext %+v", err, tp.IEExtensions)
	}

	ue := &n3iwf_context.N3IWFRanUe{}
	ue.RanUeNgapId = 3
	ue.IPAddrv4 = "192.168.5.1"
	ue.PortNumber = 4500
	pkt, err := BuildMnSwapPathSwitchRequest(ue, 42, 4, transfer)
	if err != nil {
		t.Fatalf("build PathSwitchRequest: %v", err)
	}
	pdu, err := ngap.Decoder(pkt)
	if err != nil {
		t.Fatalf("decode PathSwitchRequest: %v", err)
	}
	if pdu.InitiatingMessage == nil || pdu.InitiatingMessage.ProcedureCode.Value != ngapType.ProcedureCodePathSwitchRequest {
		t.Fatalf("not a PathSwitchRequest")
	}
	seen := map[int64]bool{}
	for _, ie := range pdu.InitiatingMessage.Value.PathSwitchRequest.ProtocolIEs.List {
		seen[ie.Id.Value] = true
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRANUENGAPID:
			if ie.Value.RANUENGAPID.Value != 3 {
				t.Fatalf("RAN UE NGAP ID %d", ie.Value.RANUENGAPID.Value)
			}
		case ngapType.ProtocolIEIDSourceAMFUENGAPID:
			if ie.Value.SourceAMFUENGAPID.Value != 42 {
				t.Fatalf("source AMF UE NGAP ID %d", ie.Value.SourceAMFUENGAPID.Value)
			}
		case ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList:
			if ie.Value.PDUSessionResourceToBeSwitchedDLList.List[0].PDUSessionID.Value != 4 {
				t.Fatalf("PDU session ID")
			}
		}
	}
	for _, id := range []int64{
		ngapType.ProtocolIEIDRANUENGAPID, ngapType.ProtocolIEIDSourceAMFUENGAPID,
		ngapType.ProtocolIEIDUserLocationInformation, ngapType.ProtocolIEIDUESecurityCapabilities,
		ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList,
	} {
		if !seen[id] {
			t.Fatalf("mandatory IE %d missing", id)
		}
	}
}

func TestMnSwapDcReleaseItem(t *testing.T) {
	item, err := BuildMnSwapDcReleaseItem(4, SwapTunnel{TEID: 9, Addr: "192.168.4.1"}, []uint8{1})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var tr ngapType.PDUSessionResourceModifyIndicationTransfer
	if err := aper.UnmarshalWithParams(item.PDUSessionResourceModifyIndicationTransfer, &tr, "valueExt"); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tr.AdditionalDLQosFlowPerTNLInformation != nil {
		t.Fatalf("DC release must not carry a DC leg")
	}
	if got := binary.BigEndian.Uint32(tr.DLQosFlowPerTNLInformation.UPTransportLayerInformation.GTPTunnel.GTPTEID.Value); got != 9 {
		t.Fatalf("own TEID %d", got)
	}
	if item.PDUSessionID.Value != 4 {
		t.Fatalf("PDU session ID %d", item.PDUSessionID.Value)
	}
}
