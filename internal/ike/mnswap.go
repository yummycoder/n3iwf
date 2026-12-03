package ike

// MN role swap between a gNB master and this N3IWF for an MN-anchored SN UE.
//
// gNB -> N3IWF ("swap to N3IWF", optionally releasing the old gNB):
//  1. The master gNB sends an Xn Handover Request (free-ran-ue Xn framing) to
//     the N3IWF's Xn endpoint. The N3IWF finds the UE's MN-anchored IKE UE by
//     SUPI, answers "deferred" with its N1 relay endpoint (the NAS TCP address
//     inside the signalling IPsec SA) and flags itself as an N3IWF target.
//  2. The gNB pushes the handover command to the UE. The UE dials the relay
//     through the signalling SA and sends "handover attach imsi-...". The
//     N3IWF answers "handover ready": the UE moves its N1 here.
//  3. The N3IWF creates a UE-associated NG connection and sends a
//     PathSwitchRequest: primary DL = its existing SN-leg DL tunnel, NR-DC
//     extension = the old master's leg (it stays serving as SN).
//  4. On the Acknowledge it re-programs n3iwf-up with the primary UL TEID.
//  5. With release, it sends a Modify Indication without DC leg: the SMF
//     removes the old gNB's tunnel. Without release the gNB stays SN.
//  6. It answers the source gNB with Handover Complete.
//
// N3IWF -> gNB ("swap back", the N3IWF stays SN), triggered on the HTTP API:
//  1. The N3IWF sends an Xn Handover Request to the target gNB with
//     sourceN3iwf=true and its own leg as the secondary leg.
//  2. The target answers deferred with its CP/DP endpoints; the N3IWF pushes
//     the handover command to the UE over the relay.
//  3. The target adopts the UE, sends a PathSwitchRequest without the DC
//     extension (primary DL = its leg), then a Modify Indication that adds
//     the N3IWF leg back as the DC leg, and answers Handover Complete with
//     the DC UL TEID.
//  4. The N3IWF re-programs n3iwf-up with that UL TEID and drops its
//     UE-associated NG connection (the AMF moved the UE to the gNB).

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/n3iwf/internal/logger"
	"github.com/free5gc/n3iwf/internal/ngap/message"
	"github.com/free5gc/n3iwf/internal/userplane"
	"github.com/free5gc/ngap/ngapType"
)

// free-ran-ue Xn framing: type(1) | imsiLen(2, BE) | imsi | JSON.
const (
	xnTypeHandoverRequest  byte = 1
	xnTypeHandoverAck      byte = 2
	xnTypeHandoverComplete byte = 3
	xnTypeForward          byte = 4

	ueHandoverCommand  = "handover command"
	ueHandoverAttach   = "handover attach"
	ueHandoverReady    = "handover ready"
	ueSecondaryRelease = "secondary release"
	// Two-phase swap to the N3IWF: after "handover ready" the UE keeps its old
	// master's CP/DP (uplink stays on it) until the N3IWF reports the outcome
	// over the relay: "swap complete" (path switched, release done) or
	// "swap failed" (the UE reverts its N1 to the old master).
	ueSwapComplete = "swap complete"
	ueSwapFailed   = "swap failed"
	// "swap complete keep": committed, but the old master could not be
	// released at the core, so the UE keeps it as the secondary.
	ueSwapKeepSuffix = " keep"
	// release-secondary handshake: N3IWF "secondary release" -> UE moves its
	// uplink, answers "secondary moved" -> N3IWF DC release -> "secondary
	// closed" (UE closes the gNB conns) or "secondary restore" (UE moves the
	// uplink back; the gNB stays the secondary).
	ueSecondaryMoved   = "secondary moved"
	ueSecondaryClosed  = "secondary closed"
	ueSecondaryRestore = "secondary restore"
	// v2: "secondary drain" - the gNB secondary is released at the core with
	// an End Marker; the UE keeps its DL open until the gNB's end marker.
	ueSecondaryDrain = "secondary drain"

	swapAttachTimeout   = 10 * time.Second
	swapNgapTimeout     = 5 * time.Second
	swapPathSwitchLimit = 10 * time.Second
	swapXnAckTimeout    = 10 * time.Second
	swapXnCompleteLimit = 20 * time.Second
)

type xnHandoverContext struct {
	Imsi              string `json:"imsi"`
	AmfUeNgapId       int64  `json:"amfUeNgapId"`
	SourceRanUeNgapId int64  `json:"sourceRanUeNgapId"`
	UlTeid            string `json:"ulTeid"`
	SecondaryDlTeid   string `json:"secDlTeid"`
	SecondaryN3Ip     string `json:"secN3Ip"`
	PduSessionId      int64  `json:"pduSessionId"`
	ReleaseSecondary  bool   `json:"releaseSecondary,omitempty"`
	SourceN3iwf       bool   `json:"sourceN3iwf,omitempty"`
	// OAI gNB (RRC-based UE): HandoverPreparationInformation (base64) from
	// the gNB master, kept by the N3IWF and passed to the swap-back target,
	// and the UPF N3 address of the primary UL tunnel.
	HoPrepInfo string `json:"hoPrepInfo,omitempty"`
	UpfN3Ip    string `json:"upfN3Ip,omitempty"`
}

type xnHandoverAck struct {
	Accepted      bool   `json:"accepted"`
	Reason        string `json:"reason,omitempty"`
	TargetCpIp    string `json:"targetCpIp"`
	TargetCpPort  int    `json:"targetCpPort"`
	TargetDpIp    string `json:"targetDpIp"`
	TargetDpPort  int    `json:"targetDpPort"`
	UlPrimaryTeid string `json:"ulPrimaryTeid"`
	UlDcTeid      string `json:"ulDcTeid"`
	Deferred      bool   `json:"deferred,omitempty"`
	TargetN3iwf   bool   `json:"targetN3iwf,omitempty"`
	// OAI gNB target: the RRC HandoverCommand (base64) the UE applies.
	RrcContainer string `json:"rrcContainer,omitempty"`
}

type ueHandoverTarget struct {
	CpIp          string `json:"cpIp"`
	CpPort        int    `json:"cpPort"`
	DpIp          string `json:"dpIp"`
	DpPort        int    `json:"dpPort"`
	N3iwf         bool   `json:"n3iwf,omitempty"`
	KeepSecondary bool   `json:"keepSecondary,omitempty"`
	RrcContainer  string `json:"rrcContainer,omitempty"`
}

func xnMarshal(t byte, imsi string, data []byte) []byte {
	b := make([]byte, 3, 3+len(imsi)+len(data))
	b[0] = t
	binary.BigEndian.PutUint16(b[1:], uint16(len(imsi))) // #nosec G115 -- IMSI strings are short
	b = append(b, imsi...)
	return append(b, data...)
}

func xnUnmarshal(b []byte) (byte, string, []byte, error) {
	if len(b) < 3 {
		return 0, "", nil, fmt.Errorf("xn pdu too short")
	}
	n := int(binary.BigEndian.Uint16(b[1:3]))
	if len(b) < 3+n {
		return 0, "", nil, fmt.Errorf("xn pdu imsi truncated")
	}
	return b[0], string(b[3 : 3+n]), b[3+n:], nil
}

func xnReadPdu(conn net.Conn, limit time.Duration) (byte, string, []byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(limit)); err != nil {
		return 0, "", nil, err
	}
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, "", nil, err
	}
	return xnUnmarshal(buf[:n])
}

func xnWriteJSON(conn net.Conn, t byte, imsi string, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = conn.Write(xnMarshal(t, imsi, payload))
	return err
}

func teidHex(t uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, t)
	return hex.EncodeToString(b)
}

func teidFromBytes(b []byte) (uint32, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

// pendingSwapAttach links an Xn handover request to the UE's relay attach.
type pendingSwapAttach struct {
	ctx      xnHandoverContext
	ikeUe    *n3iwf_context.N3IWFIkeUe
	attached chan net.Conn
}

var (
	pendingAttachMu sync.Mutex
	pendingAttaches = map[string]*pendingSwapAttach{}
)

func pendingAttachStore(supi string, p *pendingSwapAttach) {
	pendingAttachMu.Lock()
	pendingAttaches[supi] = p
	pendingAttachMu.Unlock()
}

func pendingAttachTake(supi string) *pendingSwapAttach {
	pendingAttachMu.Lock()
	defer pendingAttachMu.Unlock()
	p := pendingAttaches[supi]
	delete(pendingAttaches, supi)
	return p
}

// mnSwapIkeUe returns the UE's live MN-anchored IKE UE with its SN-leg PDU
// session (the most recent one if a reconnect left older entries).
func (s *Server) mnSwapIkeUe(supi string) (*n3iwf_context.N3IWFIkeUe, *n3iwf_context.PDUSession) {
	var best *n3iwf_context.N3IWFIkeUe
	var bestPdu *n3iwf_context.PDUSession
	s.Context().IKEUePool.Range(func(_, v any) bool {
		ikeUe, ok := v.(*n3iwf_context.N3IWFIkeUe)
		if !ok || !ikeUe.MnAnchored || ikeUe.MnSupi != supi || ikeUe.MnTempPDUSessionSetupData == nil ||
			len(ikeUe.MnTempPDUSessionSetupData.UnactivatedPDUSession) == 0 {
			return true
		}
		pdu := ikeUe.MnTempPDUSessionSetupData.UnactivatedPDUSession[0]
		if pdu == nil || pdu.GTPConnInfo == nil || pdu.GTPConnInfo.IncomingTEID == 0 || len(ikeUe.N3IWFChildSecurityAssociation) == 0 {
			return true
		}
		if best == nil || ikeUe.MnUeId > best.MnUeId {
			best, bestPdu = ikeUe, pdu
		}
		return true
	})
	return best, bestPdu
}

// setSessionUplinkTEID re-programs the SN-leg session in n3iwf-up in place
// with a new UPF UL TEID (n3iwf-up keeps the slot, outbound SA and UE MAC).
func (s *Server) setSessionUplinkTEID(ikeUe *n3iwf_context.N3IWFIkeUe, pdu *n3iwf_context.PDUSession, teid uint32) error {
	if teid == 0 || pdu.GTPConnInfo.OutgoingTEID == teid {
		return nil
	}
	old := pdu.GTPConnInfo.OutgoingTEID
	pdu.GTPConnInfo.OutgoingTEID = teid
	session, err := userplane.BuildSession(ikeUe.MnUeId, pdu, ikeUe,
		s.Config().GetIPSecGatewayAddr(), s.Config().GetN3iwfGtpBindAddress())
	if err != nil {
		pdu.GTPConnInfo.OutgoingTEID = old
		return err
	}
	gen, err := pdu.NextUserPlaneGeneration()
	if err != nil {
		pdu.GTPConnInfo.OutgoingTEID = old
		return err
	}
	ctx, cancel := context.WithTimeout(s.CancelContext(), userPlaneControlTimeout)
	defer cancel()
	if err := s.UserPlane().UpsertSession(ctx, gen, session); err != nil {
		pdu.GTPConnInfo.OutgoingTEID = old
		return err
	}
	logger.IKELog.Infof("Role swap: n3iwf-up PDU Session[%d] UL-TEID %d -> %d (generation %d)", pdu.Id, old, teid, gen)
	return nil
}

func (s *Server) anyAMF() *n3iwf_context.N3IWFAMF {
	var amf *n3iwf_context.N3IWFAMF
	s.Context().AMFPool.Range(func(_, v any) bool {
		amf, _ = v.(*n3iwf_context.N3IWFAMF)
		return amf == nil
	})
	return amf
}

// startMnRoleSwap starts the Xn endpoint and the HTTP API when configured.
func (s *Server) startMnRoleSwap() {
	xnAddr, apiAddr, ok := s.Config().GetMnRoleSwap()
	if !ok {
		return
	}
	ikeLog := logger.IKELog
	n3iwf_context.MnRelayHandler = s.handleMnRelayConn
	if xnAddr != "" {
		ikeLog.Infof("Role swap: xnListenAddress %s ignored (v2: no Xn; signalling relayed by the AMF)", xnAddr)
	}
	sock := n3iwfMnSwapSocket()
	_ = os.Remove(sock)
	if ln, err := net.Listen("unix", sock); err != nil {
		ikeLog.Errorf("Role swap: listen %s: %v", sock, err)
	} else {
		ikeLog.Infof("Role swap: socket for AMF requests on %s", sock)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					ikeLog.Errorf("Role swap: socket accept: %v", err)
					return
				}
				go s.handleSwapSockConn(conn)
			}
		}()
	}
	if apiAddr != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/n3iwf/ue/handover", s.apiSwapBack)
		mux.HandleFunc("/api/n3iwf/ue/release-secondary", s.apiReleaseSecondary)
		mux.HandleFunc("/api/n3iwf/ue/role", s.apiRole)
		srv := &http.Server{Addr: apiAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			ikeLog.Infof("Role swap: API listening on %s", apiAddr)
			if err := srv.ListenAndServe(); err != nil {
				ikeLog.Errorf("Role swap: API: %v", err)
			}
		}()
	}
}

// ---------------------------------------------------------------------------
// gNB -> N3IWF
// ---------------------------------------------------------------------------

// amfSwapMsg / amfSwapReply: one JSON request and one JSON reply per unix
// socket connection between the AMF and the N3IWF (see the AMF's
// internal/ngap/mnswap.go).
type amfSwapMsg struct {
	Type        string          `json:"type"`
	Supi        string          `json:"supi"`
	AmfUeNgapId int64           `json:"amfUeNgapId"`
	Target      string          `json:"target,omitempty"`
	Container   json.RawMessage `json:"container,omitempty"`
}

type amfSwapReply struct {
	Status    string          `json:"status"`
	Error     string          `json:"error,omitempty"`
	Container json.RawMessage `json:"container,omitempty"`
}

func n3iwfMnSwapSocket() string {
	if v := os.Getenv("N3IWF_MNSWAP_SOCKET"); v != "" {
		return v
	}
	return "/run/l25gc/n3iwf-mnswap.sock"
}

func amfMnSwapSocket() string {
	if v := os.Getenv("AMF_MNSWAP_SOCKET"); v != "" {
		return v
	}
	return "/run/l25gc/amf-mnswap.sock"
}

// handleSwapSockConn serves one AMF request: "swap-prepare" (a gNB master's
// HandoverRequired toward this N3IWF). The reply (the preparation result) is
// sent as soon as the relay is ready; the swap then continues here.
func (s *Server) handleSwapSockConn(conn net.Conn) {
	ikeLog := logger.IKELog
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var once sync.Once
	reply := func(ack xnHandoverAck) {
		once.Do(func() {
			rep := amfSwapReply{Status: "ok"}
			if !ack.Accepted {
				rep = amfSwapReply{Status: "error", Error: ack.Reason}
			} else if b, err := json.Marshal(ack); err == nil {
				rep.Container = b
			} else {
				rep = amfSwapReply{Status: "error", Error: err.Error()}
			}
			if err := json.NewEncoder(conn).Encode(rep); err != nil {
				ikeLog.Errorf("Role swap: reply to the AMF: %v", err)
			}
			_ = conn.Close()
		})
	}
	defer reply(xnHandoverAck{Accepted: false, Reason: "N3IWF: no preparation result"})
	var req amfSwapMsg
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		reply(xnHandoverAck{Accepted: false, Reason: "decode request: " + err.Error()})
		return
	}
	if req.Type != "swap-prepare" {
		reply(xnHandoverAck{Accepted: false, Reason: "unknown request type " + req.Type})
		return
	}
	s.handleSwapToN3iwf(reply, req.Supi, req.Container)
}

func (s *Server) handleSwapToN3iwf(reply func(xnHandoverAck), imsi string, data []byte) {
	ikeLog := logger.IKELog
	reject := func(reason string) {
		ikeLog.Warnf("Role swap to N3IWF for %s rejected: %s", imsi, reason)
		reply(xnHandoverAck{Accepted: false, Reason: reason})
	}
	var hc xnHandoverContext
	if err := json.Unmarshal(data, &hc); err != nil {
		reject("decode handover context: " + err.Error())
		return
	}
	if hc.Imsi == "" {
		hc.Imsi = imsi
	}
	start := time.Now()
	ikeLog.Infof("Role swap: swap-prepare from the AMF for %s (AMF UE NGAP ID %d, release old master: %v)",
		hc.Imsi, hc.AmfUeNgapId, hc.ReleaseSecondary)

	ikeUe, pdu := s.mnSwapIkeUe(hc.Imsi)
	if ikeUe == nil {
		reject("no MN-anchored SN leg for this UE")
		return
	}
	if hc.PduSessionId != 0 && hc.PduSessionId != pdu.Id {
		reject(fmt.Sprintf("PDU session %d is not the SN-leg session %d", hc.PduSessionId, pdu.Id))
		return
	}
	secTeid, err := hex.DecodeString(hc.SecondaryDlTeid)
	if err != nil || len(secTeid) != 4 || net.ParseIP(hc.SecondaryN3Ip) == nil {
		reject("bad secondary (old master) DL tunnel in handover context")
		return
	}
	amf := s.anyAMF()
	if amf == nil {
		reject("no AMF association")
		return
	}
	st := n3iwf_context.MnSwapStateFor(hc.Imsi)
	st.Mu.Lock()
	if st.Busy || st.Role == n3iwf_context.MnSwapRoleMN {
		busy := st.Busy
		st.Mu.Unlock()
		if busy {
			reject("another role swap is in progress for this UE")
		} else {
			reject("this N3IWF is already the master for this UE")
		}
		return
	}
	st.Busy = true
	if hc.HoPrepInfo != "" {
		st.HoPrepInfo = hc.HoPrepInfo
	}
	st.Mu.Unlock()
	defer func() { st.Mu.Lock(); st.Busy = false; st.Mu.Unlock() }()

	// Phase 1: prepare and wait for the UE's N1 relay attach.
	pa := &pendingSwapAttach{ctx: hc, ikeUe: ikeUe, attached: make(chan net.Conn, 1)}
	pendingAttachStore(hc.Imsi, pa)
	reply(xnHandoverAck{
		Accepted:     true,
		Deferred:     true,
		TargetN3iwf:  true,
		TargetCpIp:   s.Config().GetIPSecGatewayAddr(),
		TargetCpPort: int(s.Config().GetNasTcpPort()),
		UlDcTeid:     teidHex(pdu.GTPConnInfo.OutgoingTEID),
	})
	var relay net.Conn
	select {
	case relay = <-pa.attached:
	case <-time.After(swapAttachTimeout):
		if pendingAttachTake(hc.Imsi) != nil {
			s.swapOutcome(hc.Imsi, xnHandoverAck{Accepted: false, Reason: "timeout waiting for the UE N1 relay attach"})
			return
		}
		// The attach handler took the entry just as the timer fired: it is
		// about to hand over the relay (and has told the UE "ready").
		select {
		case relay = <-pa.attached:
		case <-time.After(2 * time.Second):
			go func() { // a relay delivered later: tell the UE, close it
				if c := <-pa.attached; c != nil {
					_, _ = c.Write([]byte(ueSwapFailed))
					_ = c.Close()
				}
			}()
			s.swapOutcome(hc.Imsi, xnHandoverAck{Accepted: false, Reason: "relay attach lost"})
			return
		}
	}
	tAttach := time.Since(start)

	// Phase 2: UE-associated NG connection + PathSwitchRequest.
	n3iwfCtx := s.Context()
	ranUe := n3iwfCtx.NewN3iwfRanUe()
	if ranUe == nil {
		s.swapOutcome(hc.Imsi, xnHandoverAck{Accepted: false, Reason: "RAN UE NGAP ID allocation failed"})
		return
	}
	ranUe.AmfUeNgapId = hc.AmfUeNgapId
	// Not added to amf.N3iwfRanUeList: that map is owned by the NGAP
	// goroutine; lookups for this UE go through the RAN UE pool.
	ranUe.AMF = amf
	if ikeUe.IKEConnection != nil && ikeUe.IKEConnection.UEAddr != nil {
		ranUe.IPAddrv4 = ikeUe.IKEConnection.UEAddr.IP.String()
		ranUe.PortNumber = int32(ikeUe.IKEConnection.UEAddr.Port) // #nosec G115
	}
	ranUe.MnSwap = st

	own := message.SwapTunnel{TEID: pdu.GTPConnInfo.IncomingTEID, Addr: s.Config().GetN3iwfGtpBindAddress()}
	oldMaster := message.SwapTunnel{TEID: binary.BigEndian.Uint32(secTeid), Addr: hc.SecondaryN3Ip}
	fail := func(reason string) {
		ikeLog.Errorf("Role swap to N3IWF for %s failed: %s", hc.Imsi, reason)
		n3iwfCtx.DeleteRanUe(ranUe.RanUeNgapId)
		// The UE still has its old master's CP/DP: tell it to revert its N1.
		if _, err := relay.Write([]byte(ueSwapFailed)); err != nil {
			ikeLog.Warnf("Role swap: notify UE of the failure: %v", err)
		}
		_ = relay.Close()
		s.swapOutcome(hc.Imsi, xnHandoverAck{Accepted: false, Reason: reason})
	}
	transfer, err := message.BuildMnSwapPathSwitchRequestTransfer(own, &oldMaster, pdu.QFIList)
	if err != nil {
		fail("build PathSwitchRequestTransfer: " + err.Error())
		return
	}
	pkt, err := message.BuildMnSwapPathSwitchRequest(ranUe, hc.AmfUeNgapId, pdu.Id, transfer)
	if err != nil {
		fail("build PathSwitchRequest: " + err.Error())
		return
	}
	psCh := make(chan n3iwf_context.PathSwitchResult, 1)
	n3iwf_context.PathSwitchWaiters.Store(ranUe.RanUeNgapId, psCh)
	defer n3iwf_context.PathSwitchWaiters.Delete(ranUe.RanUeNgapId)
	tPs := time.Now()
	if !message.SendMnSwapPathSwitchRequest(ranUe, pkt) {
		fail("send PathSwitchRequest to AMF")
		return
	}
	ikeLog.Infof("Role swap: sent PathSwitchRequest (RAN UE NGAP ID %d, primary DL %d@%s, DC ext = old master %s@%s)",
		ranUe.RanUeNgapId, own.TEID, own.Addr, hc.SecondaryDlTeid, hc.SecondaryN3Ip)
	var ps n3iwf_context.PathSwitchResult
	select {
	case ps = <-psCh:
	case <-time.After(swapPathSwitchLimit):
		ps.Err = fmt.Errorf("timeout waiting for PathSwitchRequestAcknowledge")
	}
	if !ps.Acked {
		// PathSwitchRequestFailure or no answer: the AMF did not switch the
		// UE, the old master still serves it -> revert the UE.
		fail(ps.Err.Error())
		return
	}
	if ps.Err != nil {
		// Acknowledged: the AMF moved the UE to us. Go forward; the UL keeps
		// its current TEID (the UPF matches UL by TEID, it stays valid).
		ikeLog.Errorf("Role swap: %v; committing with UL-TEID %d", ps.Err, pdu.GTPConnInfo.OutgoingTEID)
	}
	tPsAck := time.Since(tPs)
	ulPrimary, _ := teidFromBytes(ps.ULPrimaryTEID) // 0 (no change) if the Ack had none

	// Phase 3: the N3IWF leg is the primary tunnel now: use the primary UL TEID.
	// Keep the SN-leg (DC) UL TEID for the swap back.
	st.Mu.Lock()
	st.SnUlTeid = pdu.GTPConnInfo.OutgoingTEID
	st.Mu.Unlock()
	if err := s.setSessionUplinkTEID(ikeUe, pdu, ulPrimary); err != nil {
		ikeLog.Errorf("Role swap: re-program UL TEID: %v (UL keeps TEID %d)", err, pdu.GTPConnInfo.OutgoingTEID)
	}

	st.Mu.Lock()
	st.Role = n3iwf_context.MnSwapRoleMN
	st.RanUe = ranUe
	st.Relay = relay
	st.UplinkTEID = pdu.GTPConnInfo.OutgoingTEID
	st.GnbSecondary = true
	st.GnbSecondaryDlTei = append([]byte(nil), secTeid...)
	st.GnbSecondaryN3Ip = hc.SecondaryN3Ip
	st.Mu.Unlock()
	go s.serveMnRelayUplink(st, ranUe, relay)

	// Phase 4: release the old master's leg (DC release at the SMF).
	var tRel time.Duration
	if hc.ReleaseSecondary {
		t0 := time.Now()
		err := s.mnSwapDcRelease(ranUe, pdu, own)
		if err != nil {
			ikeLog.Warnf("Role swap: DC release of the old master failed: %v; retrying once", err)
			err = s.mnSwapDcRelease(ranUe, pdu, own)
		}
		if err != nil {
			ikeLog.Errorf("Role swap: DC release of the old master failed: %v (old master stays as SN)", err)
		} else {
			st.Mu.Lock()
			st.GnbSecondary = false
			st.GnbSecondaryDlTei = nil
			st.GnbSecondaryN3Ip = ""
			st.Mu.Unlock()
			tRel = time.Since(t0)
		}
	}
	st.Mu.Lock()
	keep := st.GnbSecondary
	st.Mu.Unlock()
	// Phase 5: the UE may now move its uplink (release) or keep the old
	// master as its secondary leg (keep).
	verdict := ueSwapComplete
	if keep && hc.ReleaseSecondary {
		verdict += ueSwapKeepSuffix // release failed: the UE must keep the old master
	}
	if _, err := relay.Write([]byte(verdict)); err != nil {
		ikeLog.Errorf("Role swap: send %q to UE: %v", verdict, err)
	}
	s.swapOutcome(hc.Imsi, xnHandoverAck{
		Accepted:      true,
		UlPrimaryTeid: hex.EncodeToString(ps.ULPrimaryTEID),
		UlDcTeid:      hex.EncodeToString(ps.ULDcTEID),
	})
	ikeLog.Infof("Role swap to N3IWF complete for %s: N3IWF is master (UL-TEID %d), old master %s; "+
		"attach %v, path switch %v, release %v, total %v", hc.Imsi, pdu.GTPConnInfo.OutgoingTEID,
		map[bool]string{true: "kept as SN", false: "released"}[keep], tAttach, tPsAck, tRel, time.Since(start))
}

// swapOutcome records the end of a swap to the N3IWF. v2 has no completion
// message to the old master: a release reaches it as the AMF's UE Context
// Release Command (after the End Marker); a kept old master just stays the SN.
func amfSwapCall(req amfSwapMsg) (*amfSwapReply, error) {
	conn, err := net.DialTimeout("unix", amfMnSwapSocket(), 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(swapXnAckTimeout + 3*time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var rep amfSwapReply
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

func (s *Server) swapOutcome(imsi string, msg xnHandoverAck) {
	if msg.Accepted {
		logger.IKELog.Infof("Role swap to N3IWF for %s committed", imsi)
	} else {
		logger.IKELog.Warnf("Role swap to N3IWF for %s not committed: %s", imsi, msg.Reason)
	}
}

// mnSwapDcRelease sends the DC-release Modify Indication and waits for the
// Confirm.
func (s *Server) mnSwapDcRelease(ranUe *n3iwf_context.N3IWFRanUe, pdu *n3iwf_context.PDUSession,
	own message.SwapTunnel,
) error {
	item, err := message.BuildMnSwapDcReleaseItem(pdu.Id, own, pdu.QFIList)
	if err != nil {
		return err
	}
	ch := make(chan n3iwf_context.ModifyConfirmResult, 1)
	n3iwf_context.ModifyConfirmWaiters.Store(ranUe.RanUeNgapId, ch)
	defer n3iwf_context.ModifyConfirmWaiters.Delete(ranUe.RanUeNgapId)
	message.SendPDUSessionResourceModifyIndication(ranUe, []ngapType.PDUSessionResourceModifyItemModInd{item})
	select {
	case r := <-ch:
		if r.Err != nil {
			return r.Err
		}
		if t, ok := teidFromBytes(r.ULTEID); ok {
			logger.IKELog.Infof("Role swap: DC release confirmed (UL TEID %d)", t)
		}
		return nil
	case <-time.After(swapNgapTimeout):
		return fmt.Errorf("timeout waiting for PDU Session Resource Modify Confirm")
	}
}

// handleMnRelayConn receives every NAS-TCP connection of an MN-anchored IKE
// UE. The UE's free-ran-ue N1 relay announces itself with
// "handover attach imsi-..."; n3iwue's own NAS TCP connection never sends
// anything in this mode and is just held open.
func (s *Server) handleMnRelayConn(ikeUe *n3iwf_context.N3IWFIkeUe, conn net.Conn) {
	ikeLog := logger.IKELog
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		_ = conn.Close()
		return
	}
	msg := string(buf[:n])
	if !strings.HasPrefix(msg, ueHandoverAttach+" ") {
		ikeLog.Debugf("Role swap: NAS TCP from %s is not a relay attach; ignoring", conn.RemoteAddr())
		return // keep holding it, as before
	}
	imsi := strings.TrimSpace(msg[len(ueHandoverAttach)+1:])
	// An OAI nrUE asks for framed messages ("handover attach imsi-... framed"):
	// after the unframed "handover ready", every message in both directions
	// carries a 4-byte big-endian length. free-ran-ue relays stay unframed.
	framed := false
	if strings.HasSuffix(imsi, " "+relayFramedFlag) {
		framed = true
		imsi = strings.TrimSpace(strings.TrimSuffix(imsi, " "+relayFramedFlag))
	}
	if imsi != ikeUe.MnSupi {
		ikeLog.Warnf("Role swap: relay attach for %s over the IPsec SA of %s: refused", imsi, ikeUe.MnSupi)
		_ = conn.Close()
		return
	}
	pa := pendingAttachTake(imsi)
	if pa == nil {
		ikeLog.Warnf("Role swap: relay attach for %s without a pending handover: refused", imsi)
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte(ueHandoverReady)); err != nil {
		ikeLog.Errorf("Role swap: send handover ready: %v", err)
		_ = conn.Close()
		return
	}
	ikeLog.Infof("Role swap: UE %s N1 relay attached from %s; sent handover ready (framed: %v)", imsi, conn.RemoteAddr(), framed)
	if framed {
		conn = newFramedConn(conn)
	}
	pa.attached <- conn
}

const relayFramedFlag = "framed"

// framedConn gives one relay message per Read and sends one message per
// Write, with a 4-byte big-endian length prefix on the wire.
type framedConn struct {
	net.Conn
	wmu     sync.Mutex
	rmu     sync.Mutex
	pending []byte
}

func newFramedConn(c net.Conn) *framedConn { return &framedConn{Conn: c} }

func (f *framedConn) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	b := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(b, uint32(len(p))) // #nosec G115 -- relay messages are small
	copy(b[4:], p)
	if _, err := f.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *framedConn) Read(p []byte) (int, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	if len(f.pending) == 0 {
		var h [4]byte
		if _, err := io.ReadFull(f.Conn, h[:]); err != nil {
			return 0, err
		}
		l := binary.BigEndian.Uint32(h[:])
		if l > 1<<20 {
			return 0, fmt.Errorf("relay message of %d bytes", l)
		}
		f.pending = make([]byte, l)
		if _, err := io.ReadFull(f.Conn, f.pending); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// serveMnRelayUplink forwards the UE's UL NAS (one PDU per read, the
// free-ran-ue N1 framing) as Uplink NAS Transport while this relay is the
// UE's N1.
func (s *Server) serveMnRelayUplink(st *n3iwf_context.MnSwapState, ranUe *n3iwf_context.N3IWFRanUe, conn net.Conn) {
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			st.Mu.Lock()
			if st.Relay == conn {
				st.Relay = nil
			}
			st.Mu.Unlock()
			logger.IKELog.Infof("Role swap: UE %s N1 relay closed (%v)", st.Supi, err)
			return
		}
		if n == 0 {
			continue
		}
		if msg := string(buf[:n]); msg == ueSecondaryMoved {
			select {
			case st.RelayCtl <- msg:
			default:
			}
			continue
		}
		st.Mu.Lock()
		current := st.RanUe
		st.Mu.Unlock()
		if current != ranUe {
			continue // swapped back: the gNB is the UE's RAN node now
		}
		nas := append([]byte(nil), buf[:n]...)
		logger.IKELog.Infof("Role swap: UE %s UL NAS (%d bytes) -> AMF", st.Supi, n)
		message.SendUplinkNASTransport(ranUe, nas)
	}
}

// ---------------------------------------------------------------------------
// N3IWF -> gNB (API)
// ---------------------------------------------------------------------------

type apiSwapRequest struct {
	Imsi string `json:"imsi"`
	// Target: the target gNB as the AMF knows it (its N2 IP address or gNB ID).
	// TargetXn (host:port, v1) is accepted and reduced to its host.
	Target   string `json:"target"`
	TargetXn string `json:"targetXn"`
}

type apiSwapResponse struct {
	Message string `json:"message"`
	Role    string `json:"role,omitempty"`
	UlTeid  uint32 `json:"ulTeid,omitempty"`
	Millis  int64  `json:"ms,omitempty"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) apiRole(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	n3iwf_context.MnSwapStates(func(st *n3iwf_context.MnSwapState) bool {
		st.Mu.Lock()
		e := map[string]any{"role": st.Role, "ulTeid": st.UplinkTEID, "gnbSecondary": st.GnbSecondary,
			"relay": st.Relay != nil, "busy": st.Busy}
		if st.RanUe != nil {
			e["ranUeNgapId"] = st.RanUe.RanUeNgapId
			e["amfUeNgapId"] = st.RanUe.AmfUeNgapId
		}
		st.Mu.Unlock()
		out[st.Supi] = e
		return true
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiSwapBack(w http.ResponseWriter, r *http.Request) {
	ikeLog := logger.IKELog
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiSwapResponse{Message: "POST only"})
		return
	}
	var req apiSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Target == "" && req.TargetXn != "" {
		req.Target = req.TargetXn
		if h, _, e := net.SplitHostPort(req.TargetXn); e == nil {
			req.Target = h
		}
	}
	if req.Imsi == "" || req.Target == "" {
		writeJSON(w, http.StatusBadRequest, apiSwapResponse{Message: "need {imsi, target}"})
		return
	}
	st, ok := n3iwf_context.MnSwapStateLoad(req.Imsi)
	if !ok {
		writeJSON(w, http.StatusNotFound, apiSwapResponse{Message: "unknown UE"})
		return
	}
	st.Mu.Lock()
	switch {
	case st.Busy:
		st.Mu.Unlock()
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "role swap in progress"})
		return
	case st.Role != n3iwf_context.MnSwapRoleMN || st.RanUe == nil:
		st.Mu.Unlock()
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "N3IWF is not the master for this UE"})
		return
	case st.Relay == nil:
		st.Mu.Unlock()
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "no N1 relay connection to the UE"})
		return
	case st.GnbSecondary:
		st.Mu.Unlock()
		writeJSON(w, http.StatusConflict, apiSwapResponse{
			Message: "a gNB is still the secondary: release it first (/api/n3iwf/ue/release-secondary)"})
		return
	}
	st.Busy = true
	ranUe, relay := st.RanUe, st.Relay
	st.Mu.Unlock()
	defer func() { st.Mu.Lock(); st.Busy = false; st.Mu.Unlock() }()

	start := time.Now()
	ulTeid, err := s.swapBackToGnb(st, ranUe, relay, req.Target)
	if err != nil {
		ikeLog.Errorf("Role swap back to gNB %s for %s failed: %v", req.Target, req.Imsi, err)
		writeJSON(w, http.StatusInternalServerError, apiSwapResponse{Message: err.Error()})
		return
	}
	ms := time.Since(start).Milliseconds()
	ikeLog.Infof("Role swap back complete for %s: gNB %s is master, N3IWF is SN (UL-TEID %d), %d ms",
		req.Imsi, req.Target, ulTeid, ms)
	writeJSON(w, http.StatusOK, apiSwapResponse{
		Message: fmt.Sprintf("UE %s: master moved to %s, N3IWF is SN", req.Imsi, req.Target),
		Role:    n3iwf_context.MnSwapRoleSN, UlTeid: ulTeid, Millis: ms,
	})
}

func (s *Server) swapBackToGnb(st *n3iwf_context.MnSwapState, ranUe *n3iwf_context.N3IWFRanUe,
	relay net.Conn, target string,
) (uint32, error) {
	ikeLog := logger.IKELog
	ikeUe, pdu := s.mnSwapIkeUe(st.Supi)
	if ikeUe == nil {
		return 0, fmt.Errorf("no MN-anchored SN leg for this UE")
	}
	hc := xnHandoverContext{
		Imsi:              st.Supi,
		AmfUeNgapId:       ranUe.AmfUeNgapId,
		SourceRanUeNgapId: ranUe.RanUeNgapId,
		UlTeid:            teidHex(pdu.GTPConnInfo.OutgoingTEID),
		SecondaryDlTeid:   teidHex(pdu.GTPConnInfo.IncomingTEID),
		SecondaryN3Ip:     s.Config().GetN3iwfGtpBindAddress(),
		PduSessionId:      pdu.Id,
		SourceN3iwf:       true,
		UpfN3Ip:           pdu.GTPConnInfo.UPFIPAddr,
	}
	st.Mu.Lock()
	hc.HoPrepInfo = st.HoPrepInfo
	st.Mu.Unlock()
	hcJSON, err := json.Marshal(hc)
	if err != nil {
		return 0, err
	}
	// Completion signal: the AMF releases our UE-associated NG connection
	// (UE Context Release Command) once the target's PathSwitch succeeded.
	done := make(chan struct{}, 1)
	n3iwf_context.SwapBackDone.Store(ranUe.RanUeNgapId, done)
	defer n3iwf_context.SwapBackDone.Delete(ranUe.RanUeNgapId)
	rep, err := amfSwapCall(amfSwapMsg{Type: "handover-required", Supi: st.Supi,
		AmfUeNgapId: ranUe.AmfUeNgapId, Target: target, Container: hcJSON})
	if err != nil {
		return 0, fmt.Errorf("AMF handover-required: %w", err)
	}
	if rep.Status != "ok" {
		return 0, fmt.Errorf("target not prepared: %s", rep.Error)
	}
	var ack xnHandoverAck
	if err := json.Unmarshal(rep.Container, &ack); err != nil {
		return 0, fmt.Errorf("decode target-to-source container: %w", err)
	}
	if !ack.Accepted {
		return 0, fmt.Errorf("target rejected: %s", ack.Reason)
	}
	if !ack.Deferred {
		return 0, fmt.Errorf("target did not prepare a deferred handover")
	}
	cmd, err := json.Marshal(ueHandoverTarget{CpIp: ack.TargetCpIp, CpPort: ack.TargetCpPort,
		DpIp: ack.TargetDpIp, DpPort: ack.TargetDpPort, RrcContainer: ack.RrcContainer})
	if err != nil {
		return 0, err
	}
	if _, err := relay.Write(append([]byte(ueHandoverCommand+" "), cmd...)); err != nil {
		return 0, fmt.Errorf("send handover command to UE: %w", err)
	}
	ikeLog.Infof("Role swap back: sent handover command to UE %s (target %s:%d)", st.Supi, ack.TargetCpIp, ack.TargetCpPort)

	select {
	case <-done:
	case <-time.After(swapXnCompleteLimit):
		// After "handover ready" the UE has already left this relay (it
		// closes it); the core's state then depends on how far the target
		// got. Report what we know.
		st.Mu.Lock()
		left := st.Relay == nil
		st.Mu.Unlock()
		return 0, fmt.Errorf("swap back did not complete (no release of this N3IWF's NG connection "+
			"within %v); UE left the N3IWF relay: %v", swapXnCompleteLimit, left)
	}

	// The gNB is the UE's RAN node at the AMF now; the AMF released our
	// UE-associated NG connection (mnSwapContextRelease). Keep the user plane
	// as the SN leg with the DC UL TEID it had before the swap to the N3IWF.
	st.Mu.Lock()
	snUl := st.SnUlTeid
	st.Mu.Unlock()
	if snUl != 0 {
		if err := s.setSessionUplinkTEID(ikeUe, pdu, snUl); err != nil {
			ikeLog.Errorf("Role swap back: re-program UL TEID: %v", err)
		}
	}
	st.Mu.Lock()
	st.Role = n3iwf_context.MnSwapRoleSN
	st.RanUe = nil
	st.Relay = nil
	st.UplinkTEID = pdu.GTPConnInfo.OutgoingTEID
	st.Mu.Unlock()
	_ = relay.Close()
	return pdu.GTPConnInfo.OutgoingTEID, nil
}

func (s *Server) apiReleaseSecondary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiSwapResponse{Message: "POST only"})
		return
	}
	var req apiSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Imsi == "" {
		writeJSON(w, http.StatusBadRequest, apiSwapResponse{Message: "need {imsi}"})
		return
	}
	st, ok := n3iwf_context.MnSwapStateLoad(req.Imsi)
	if !ok {
		writeJSON(w, http.StatusNotFound, apiSwapResponse{Message: "unknown UE"})
		return
	}
	st.Mu.Lock()
	if st.Busy || st.Role != n3iwf_context.MnSwapRoleMN || st.RanUe == nil || !st.GnbSecondary {
		st.Mu.Unlock()
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "no retained gNB secondary to release"})
		return
	}
	st.Busy = true
	ranUe, relay := st.RanUe, st.Relay
	st.Mu.Unlock()
	defer func() { st.Mu.Lock(); st.Busy = false; st.Mu.Unlock() }()

	ikeUe, pdu := s.mnSwapIkeUe(req.Imsi)
	if ikeUe == nil {
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "no MN-anchored SN leg for this UE"})
		return
	}
	start := time.Now()
	// The UE moves its uplink off the gNB first (the gNB's DC UL TEID dies
	// with the DC release) and confirms; only then is the DC leg released.
	// The UE keeps the gNB DP open for DL until the outcome.
	if relay == nil {
		writeJSON(w, http.StatusConflict, apiSwapResponse{Message: "no N1 relay connection to the UE"})
		return
	}
	for len(st.RelayCtl) > 0 {
		<-st.RelayCtl
	}
	if _, err := relay.Write([]byte(ueSecondaryRelease)); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiSwapResponse{Message: "notify UE: " + err.Error()})
		return
	}
	select {
	case <-st.RelayCtl:
	case <-time.After(3 * time.Second):
		_, _ = relay.Write([]byte(ueSecondaryRestore))
		writeJSON(w, http.StatusInternalServerError, apiSwapResponse{Message: "UE did not confirm the uplink move"})
		return
	}
	tMoved := time.Since(start)
	own := message.SwapTunnel{TEID: pdu.GTPConnInfo.IncomingTEID, Addr: s.Config().GetN3iwfGtpBindAddress()}
	err := s.mnSwapDcRelease(ranUe, pdu, own)
	if err != nil {
		logger.IKELog.Warnf("Role swap: DC release failed: %v; retrying once", err)
		err = s.mnSwapDcRelease(ranUe, pdu, own)
	}
	if err != nil {
		_, _ = relay.Write([]byte(ueSecondaryRestore))
		writeJSON(w, http.StatusInternalServerError, apiSwapResponse{Message: "DC release: " + err.Error() + " (UE restored the gNB secondary)"})
		return
	}
	st.Mu.Lock()
	st.GnbSecondary = false
	st.GnbSecondaryDlTei = nil
	st.GnbSecondaryN3Ip = ""
	st.Mu.Unlock()
	// The UPF stopped the gNB leg and sent it an End Marker; the AMF releases
	// the gNB, which delivers its last DL, sends the UE its data-plane end
	// marker and only then closes. The UE drains until then.
	if _, err := relay.Write([]byte(ueSecondaryDrain)); err != nil {
		logger.IKELog.Warnf("Role swap: notify UE of the draining secondary: %v", err)
	}
	logger.IKELog.Infof("Role swap: UE moved its uplink in %v", tMoved)
	ms := time.Since(start).Milliseconds()
	logger.IKELog.Infof("Role swap: gNB secondary of %s released (%d ms)", req.Imsi, ms)
	writeJSON(w, http.StatusOK, apiSwapResponse{Message: "gNB secondary released", Role: n3iwf_context.MnSwapRoleMN, Millis: ms})
}
