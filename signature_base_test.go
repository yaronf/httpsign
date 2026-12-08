package httpsign

import (
	"bytes"
	"net/http"
	"testing"
)

func TestSignatureBaseRejectsNonASCIIAndNewlines(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 64)
	cases := []struct {
		name  string
		hdr   string
		value string
	}{
		{name: "non-ascii", hdr: "x-a", value: "caf\u00e9"},
		{name: "newline", hdr: "x-b", value: "v\n\"@method\": POST"},
		{name: "cr", hdr: "x-c", value: "v\rrest"},
		{name: "del", hdr: "x-d", value: "v\x7f"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fields := Headers(tc.hdr)
			signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), fields)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest("GET", "https://example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(tc.hdr, tc.value)
			if _, _, err := SignRequest("sig1", *signer, req); err == nil {
				t.Fatalf("SignRequest() succeeded for %s value %q, want error", tc.name, tc.value)
			}
		})
	}
}
