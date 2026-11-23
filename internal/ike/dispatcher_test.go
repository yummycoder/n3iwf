package ike

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ike_message "github.com/free5gc/ike/message"
	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
)

func TestHasExpectedMessageID(t *testing.T) {
	ikeSA := &n3iwf_context.IKESecurityAssociation{
		InitiatorMessageID: 3,
		ResponderMessageID: 7,
	}

	tests := []struct {
		name       string
		isResponse bool
		messageID  uint32
		expected   bool
	}{
		{name: "request exact match", messageID: 3, expected: true},
		{name: "request stale", messageID: 2, expected: false},
		{name: "request fast forward", messageID: 4, expected: false},
		{name: "response exact match", isResponse: true, messageID: 7, expected: true},
		{name: "response stale", isResponse: true, messageID: 6, expected: false},
		{name: "response fast forward", isResponse: true, messageID: 8, expected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flags := uint8(0)
			if tt.isResponse {
				flags = ike_message.ResponseBitCheck
			}
			message := &ike_message.IKEMessage{
				IKEHeader: &ike_message.IKEHeader{
					Flags:     flags,
					MessageID: tt.messageID,
				},
			}

			require.Equal(t, tt.expected, hasExpectedMessageID(message, ikeSA))
			require.Equal(t, uint32(3), ikeSA.InitiatorMessageID)
			require.Equal(t, uint32(7), ikeSA.ResponderMessageID)
		})
	}
}

func TestDispatchResendsCachedResponse(t *testing.T) {
	n3iwf, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer n3iwf.Close()
	ue, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ue.Close()
	ueAddr := ue.LocalAddr().(*net.UDPAddr)
	n3iwfAddr := n3iwf.LocalAddr().(*net.UDPAddr)

	ikeSA := &n3iwf_context.IKESecurityAssociation{InitiatorMessageID: 8, ResponderMessageID: 2}
	cached := []byte("cached response to request 7")
	ikeSA.StoreLastResponse(7, cached)
	request := func(id uint32) *ike_message.IKEMessage {
		return &ike_message.IKEMessage{IKEHeader: &ike_message.IKEHeader{
			ExchangeType: ike_message.INFORMATIONAL, MessageID: id,
		}}
	}

	// retransmission of the request just answered: cached response resent, state unchanged
	s := &Server{}
	s.Dispatch(n3iwf, n3iwfAddr, ueAddr, request(7), nil, ikeSA)
	buf := make([]byte, 128)
	require.NoError(t, ue.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := ue.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, cached, buf[:n])
	require.Equal(t, uint32(8), ikeSA.InitiatorMessageID)

	// older request, or nothing cached for it: no resend
	require.False(t, resendCachedResponse(n3iwf, ueAddr, request(6), ikeSA))
	ikeSA.StoreLastResponse(5, cached)
	require.False(t, resendCachedResponse(n3iwf, ueAddr, request(7), ikeSA))
	// the next new request is processed normally
	require.False(t, resendCachedResponse(n3iwf, ueAddr, request(8), ikeSA))
}
