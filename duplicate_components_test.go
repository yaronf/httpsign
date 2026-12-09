package httpsign

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestDuplicateComponentIdentifiersRejected(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 64)
	cases := []struct {
		name   string
		fields Fields
	}{
		{
			name:   "duplicate derived",
			fields: Headers("@method", "@method"),
		},
		{
			name:   "duplicate header",
			fields: Headers("content-type", "content-type"),
		},
		{
			name:   "duplicate query-param same name",
			fields: *NewFields().AddQueryParam("a").AddQueryParam("a"),
		},
		{
			name: "same name and params different order",
			fields: func() Fields {
				// "content-type";bs;tr vs "content-type";tr;bs — equivalent per RFC 9421 §2.
				f1 := fromHeaderName("content-type")
				f1.markBinarySequence()
				f1.markTrailer()
				f2 := fromHeaderName("content-type")
				f2.markTrailer()
				f2.markBinarySequence()
				return Fields{f: []field{*f1, *f2}}
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), tc.fields)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest("GET", "https://example.com/?a=1", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "text/plain")
			req.Trailer = http.Header{"Content-Type": []string{"text/plain"}}
			if _, _, err := SignRequest("sig1", *signer, req); err == nil {
				t.Fatal("SignRequest() succeeded with duplicate component identifiers, want error")
			}
		})
	}
}

func TestDistinctComponentIdentifiersAllowed(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 64)
	fields := *NewFields().
		AddHeader("content-type").
		AddHeaderExt("content-type", false, true, false, false). // ;bs
		AddQueryParam("a").
		AddQueryParam("b")
	signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), fields)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("GET", "https://example.com/?a=1&b=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	sigInput, sig, err := SignRequest("sig1", *signer, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	if err := VerifyRequest("sig1", *verifier, req); err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
}

func TestDuplicateComponentIdentifiersRejectedOnVerify(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 64)
	// Craft Signature-Input with a duplicate; verification must fail when building the base.
	req, err := http.NewRequest("GET", "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Signature-Input", `sig1=("@method" "@method");created=1;keyid="k"`)
	req.Header.Set("Signature", "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:")
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), Headers("@method"))
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyRequest("sig1", *verifier, req)
	if err == nil {
		t.Fatal("VerifyRequest() succeeded with duplicate @method in Signature-Input, want error")
	}
	if !strings.Contains(err.Error(), "duplicate component identifier") {
		t.Fatalf("VerifyRequest() error = %v, want duplicate component identifier", err)
	}
}
