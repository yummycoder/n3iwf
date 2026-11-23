package ike

import (
	"net"
	"runtime/debug"

	ike_message "github.com/free5gc/ike/message"
	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/n3iwf/internal/logger"
)

func (s *Server) Dispatch(
	udpConn *net.UDPConn,
	localAddr, remoteAddr *net.UDPAddr,
	ikeMessage *ike_message.IKEMessage, msg []byte,
	ikeSA *n3iwf_context.IKESecurityAssociation,
) {
	ikeLog := logger.IKELog
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			ikeLog.Errorf("panic: %v\n%s", p, string(debug.Stack()))
		}
	}()

	if ikeSA != nil && ikeMessage.ExchangeType != ike_message.IKE_SA_INIT {
		if resendCachedResponse(udpConn, remoteAddr, ikeMessage, ikeSA) {
			return
		}
		if !hasExpectedMessageID(ikeMessage, ikeSA) {
			return
		}
	}

	switch ikeMessage.ExchangeType {
	case ike_message.IKE_SA_INIT:
		s.HandleIKESAINIT(udpConn, localAddr, remoteAddr, ikeMessage, msg)
	case ike_message.IKE_AUTH:
		s.HandleIKEAUTH(udpConn, localAddr, remoteAddr, ikeMessage, ikeSA)
	case ike_message.CREATE_CHILD_SA:
		s.HandleCREATECHILDSA(udpConn, localAddr, remoteAddr, ikeMessage, ikeSA)
	case ike_message.INFORMATIONAL:
		s.HandleInformational(udpConn, localAddr, remoteAddr, ikeMessage, ikeSA)
	default:
		ikeLog.Warnf("Unimplemented IKE message type, exchange type: %d", ikeMessage.ExchangeType)
	}
}

func hasExpectedMessageID(
	ikeMessage *ike_message.IKEMessage,
	ikeSA *n3iwf_context.IKESecurityAssociation,
) bool {
	ikeLog := logger.IKELog
	if !ikeMessage.IsResponse() {
		if ikeMessage.MessageID != ikeSA.InitiatorMessageID {
			ikeLog.Warnf("Unexpected request MessageID. Expected %d, got %d",
				ikeSA.InitiatorMessageID, ikeMessage.MessageID)
			return false
		}
		return true
	}

	if ikeMessage.MessageID != ikeSA.ResponderMessageID {
		ikeLog.Warnf("Unexpected response MessageID. Expected %d, got %d",
			ikeSA.ResponderMessageID, ikeMessage.MessageID)
		return false
	}
	return true
}

// resendCachedResponse handles a retransmitted request (RFC 7296 2.1): a request whose MessageID is the one just
// answered is not processed again; the N3IWF resends the response it sent, unchanged. Without this, a lost response
// leaves the UE retransmitting until it gives up and deletes the IKE SA (e.g. a DPD exchange over a lossy link).
func resendCachedResponse(
	udpConn *net.UDPConn, remoteAddr *net.UDPAddr,
	ikeMessage *ike_message.IKEMessage,
	ikeSA *n3iwf_context.IKESecurityAssociation,
) bool {
	if ikeMessage.IsResponse() || ikeMessage.MessageID+1 != ikeSA.InitiatorMessageID {
		return false
	}
	pkt, ok := ikeSA.LastResponse(ikeMessage.MessageID)
	if !ok {
		return false
	}
	ikeLog := logger.IKELog
	if err := WriteIKEPacketToUE(udpConn, remoteAddr, pkt); err != nil {
		ikeLog.Warnf("Retransmitted request MessageID %d: resend of cached response failed: %v",
			ikeMessage.MessageID, err)
	} else {
		ikeLog.Infof("Retransmitted request MessageID %d (exchange %d): resent cached response",
			ikeMessage.MessageID, ikeMessage.ExchangeType)
	}
	return true
}
