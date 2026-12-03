package context

import (
	"net"
	"sync"
)

// MN role swap (gNB master <-> N3IWF master) for an MN-anchored SN UE.
//
// In SN mode the N3IWF only carries a user-plane leg of the UE's PDU session
// (the SMF's NR-DC "DC tunnel"); it has no UE-associated NGAP. When a gNB
// hands the master role to the N3IWF, the N3IWF becomes the UE's RAN node at
// the AMF: it gets a UE-associated NG connection (an N3IWFRanUe with
// MnSwap != nil), relays the UE's NAS over a TCP connection inside the
// signalling IPsec SA, and its leg becomes the session's primary tunnel. The
// IKE SA, child SAs and the n3iwf-up session are never torn down by a swap.

// Roles of the N3IWF leg for one UE.
const (
	MnSwapRoleSN = "sn" // N3IWF leg is the secondary (DC tunnel); a gNB is master
	MnSwapRoleMN = "mn" // N3IWF is the master (primary tunnel, UE-associated NGAP)
)

// MnSwapState is the per-UE role-swap state, keyed by SUPI.
type MnSwapState struct {
	Mu sync.Mutex

	Supi string
	Role string

	// RanUe is the UE-associated NG connection while Role == MnSwapRoleMN.
	RanUe *N3IWFRanUe
	// Relay is the UE's N1 connection (free-ran-ue raw NAS framing) while the
	// N3IWF is master.
	Relay net.Conn

	// UplinkTEID is the UPF UL TEID the N3IWF leg currently uses.
	UplinkTEID uint32
	// SnUlTeid is the SN-leg (DC) UL TEID before the swap to master; it is
	// restored on the swap back.
	SnUlTeid uint32

	// GnbSecondary is set while the old gNB master is retained as the SN
	// (swap without release). Its DL tunnel is kept for the later release.
	GnbSecondary      bool
	GnbSecondaryDlTei []byte
	GnbSecondaryN3Ip  string

	// Busy serialises swap procedures for this UE.
	Busy bool

	// RelayCtl receives the UE's control replies on the relay (e.g.
	// "secondary moved"); everything else read there is UL NAS.
	RelayCtl chan string

	// HoPrepInfo is the RRC HandoverPreparationInformation (base64) an OAI
	// gNB master passed with the swap to this N3IWF; it is the UE context a
	// gNB target needs on the swap back (UE capabilities, RRC config).
	HoPrepInfo string
}

// PathSwitchResult is delivered by the NGAP handler to the waiting swap.
type PathSwitchResult struct {
	ULPrimaryTEID []byte
	ULDcTEID      []byte
	// Acked: an Acknowledge arrived, so the AMF has already switched the UE
	// to this N3IWF (even if its transfer could not be decoded).
	Acked bool
	Err   error
}

// ModifyConfirmResult is delivered by the NGAP handler to the waiting swap.
type ModifyConfirmResult struct {
	ULTEID []byte
	Err    error
}

var (
	mnSwapStates sync.Map // SUPI -> *MnSwapState

	// PathSwitchWaiters: RAN UE NGAP ID -> chan PathSwitchResult (buffered 1)
	PathSwitchWaiters sync.Map
	// SwapBackDone: RAN UE NGAP ID -> chan struct{}, signalled when the AMF
	// releases the N3IWF master's NG connection after a swap back.
	SwapBackDone sync.Map
	// ModifyConfirmWaiters: RAN UE NGAP ID -> chan ModifyConfirmResult (buffered 1)
	ModifyConfirmWaiters sync.Map

	// MnRelayHandler receives every NAS-TCP connection of an MN-anchored IKE
	// UE (set by the IKE server when the role swap is enabled). The UE's
	// free-ran-ue N1 relay is told apart from n3iwue's own NAS TCP connection
	// by its first message.
	MnRelayHandler func(ikeUe *N3IWFIkeUe, conn net.Conn)
)

// MnSwapStateFor returns the state for a SUPI, creating it in SN role.
func MnSwapStateFor(supi string) *MnSwapState {
	v, _ := mnSwapStates.LoadOrStore(supi, &MnSwapState{Supi: supi, Role: MnSwapRoleSN, RelayCtl: make(chan string, 4)})
	return v.(*MnSwapState)
}

// MnSwapStateLoad returns the state for a SUPI if one exists.
func MnSwapStateLoad(supi string) (*MnSwapState, bool) {
	v, ok := mnSwapStates.Load(supi)
	if !ok {
		return nil, false
	}
	return v.(*MnSwapState), true
}

// MnSwapStates calls f for every UE state.
func MnSwapStates(f func(*MnSwapState) bool) {
	mnSwapStates.Range(func(_, v any) bool { return f(v.(*MnSwapState)) })
}

// DeliverPathSwitch hands an Ack/Failure to the swap waiting on ranUeNgapId.
func DeliverPathSwitch(ranUeNgapId int64, res PathSwitchResult) bool {
	v, ok := PathSwitchWaiters.Load(ranUeNgapId)
	if !ok {
		return false
	}
	select {
	case v.(chan PathSwitchResult) <- res:
	default:
	}
	return true
}

// DeliverModifyConfirm hands a Modify Confirm to the swap waiting on ranUeNgapId.
func DeliverModifyConfirm(ranUeNgapId int64, res ModifyConfirmResult) bool {
	v, ok := ModifyConfirmWaiters.Load(ranUeNgapId)
	if !ok {
		return false
	}
	select {
	case v.(chan ModifyConfirmResult) <- res:
	default:
	}
	return true
}
