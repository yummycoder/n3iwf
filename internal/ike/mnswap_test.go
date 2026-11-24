package ike

import (
	"encoding/json"
	"testing"
)

func TestXnFramingRoundTrip(t *testing.T) {
	b := xnMarshal(xnTypeHandoverAck, "imsi-208930000000001", []byte(`{"accepted":true}`))
	// free-ran-ue framing: type | imsiLen (BE16) | imsi | data
	if b[0] != xnTypeHandoverAck || int(b[1])<<8|int(b[2]) != len("imsi-208930000000001") {
		t.Fatalf("header %v", b[:3])
	}
	ty, imsi, data, err := xnUnmarshal(b)
	if err != nil || ty != xnTypeHandoverAck || imsi != "imsi-208930000000001" || string(data) != `{"accepted":true}` {
		t.Fatalf("round trip: %d %q %q %v", ty, imsi, data, err)
	}
	if _, _, _, err := xnUnmarshal([]byte{1, 0, 9, 'a'}); err == nil {
		t.Fatalf("truncated IMSI accepted")
	}
}

// The JSON field names must match free-ran-ue gnb/handover.go.
func TestXnJSONFieldNames(t *testing.T) {
	in := `{"imsi":"imsi-1","amfUeNgapId":5,"sourceRanUeNgapId":2,"ulTeid":"00000003","secDlTeid":"0000000a",` +
		`"secN3Ip":"192.168.6.2","pduSessionId":4,"releaseSecondary":true}`
	var hc xnHandoverContext
	if err := json.Unmarshal([]byte(in), &hc); err != nil {
		t.Fatal(err)
	}
	if hc.AmfUeNgapId != 5 || hc.SecondaryDlTeid != "0000000a" || hc.SecondaryN3Ip != "192.168.6.2" ||
		hc.PduSessionId != 4 || !hc.ReleaseSecondary || hc.SourceN3iwf {
		t.Fatalf("decoded %+v", hc)
	}
	out, _ := json.Marshal(xnHandoverAck{Accepted: true, Deferred: true, TargetN3iwf: true, TargetCpIp: "10.0.0.1", TargetCpPort: 20000})
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	for _, k := range []string{"accepted", "deferred", "targetN3iwf", "targetCpIp", "targetCpPort", "targetDpIp", "targetDpPort"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("ack JSON lacks %q: %s", k, out)
		}
	}
	if teidHex(0x0a) != "0000000a" {
		t.Fatalf("teidHex")
	}
}
