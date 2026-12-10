package httpsign_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"

	"github.com/yaronf/httpsign"
)

func ExampleMessage_Verify() {
	// Prefer VerifyRequest when you have an *http.Request.
	// Use Message when you only have parts (e.g. fields from a serverless event).
	config := httpsign.NewVerifyConfig().SetKeyID("my-shared-secret").SetVerifyCreated(false) // for testing only
	verifier, _ := httpsign.NewHMACSHA256Verifier(bytes.Repeat([]byte{0x77}, 64), config,
		httpsign.Headers("@authority", "Date", "@method"))

	headers := make(http.Header)
	headers.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	headers.Set("Signature-Input", `sig77=("@authority" "date" "@method");alg="hmac-sha256";keyid="my-shared-secret"`)
	headers.Set("Signature", `sig77=:3e9KqLP62NHfHY5OMG4036+U6tvBowZF35ALzTjpsf0=:`)
	u, _ := url.Parse("https://example.org/foo")

	msg, _ := httpsign.NewMessage(httpsign.NewMessageConfig().
		WithMethod("GET").
		WithURL(u).
		WithHeaders(headers).
		WithAuthority("example.org").
		WithScheme("https"))
	_, err := msg.Verify("sig77", *verifier)
	fmt.Printf("verified: %t\n", err == nil)
	// Output:
	// verified: true
}

func ExampleMessageConfig_WithAssociatedRequest() {
	// Prefer VerifyResponse when you have an *http.Response.
	// Use Message when you only have parts, including ;req components from the request.
	key := bytes.Repeat([]byte{0x42}, 64)
	fields := *httpsign.NewFields().
		AddHeader("@status").
		AddRequestComponent("@method").
		AddRequestComponent("@path")
	verifier, _ := httpsign.NewHMACSHA256Verifier(key, httpsign.NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)

	headers := make(http.Header)
	headers.Set("Signature-Input", `sig1=("@status" "@method";req "@path";req);alg="hmac-sha256";keyid="k"`)
	headers.Set("Signature", `sig1=:XAWS3UdUZw+sjWB0tNltjG9Xs3SFWBuQf1gXCOqstA8=:`)
	reqURL, _ := url.Parse("https://example.com/foo")

	msg, _ := httpsign.NewMessage(httpsign.NewMessageConfig().
		WithStatusCode(200).
		WithHeaders(headers).
		WithAssociatedRequest("POST", reqURL, make(http.Header), "example.com", "https"))
	_, err := msg.Verify("sig1", *verifier)
	fmt.Printf("verified: %t\n", err == nil)
	// Output:
	// verified: true
}
