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
	key := bytes.Repeat([]byte{0x77}, 64)
	fields := httpsign.Headers("@authority", "Date", "@method")
	signer, _ := httpsign.NewHMACSHA256Signer(key, httpsign.NewSignConfig().SetKeyID("my-shared-secret").SignCreated(false), fields)
	verifier, _ := httpsign.NewHMACSHA256Verifier(key, httpsign.NewVerifyConfig().SetKeyID("my-shared-secret").SetVerifyCreated(false), fields)

	u, _ := url.Parse("https://example.org/foo")
	req := &http.Request{Method: "GET", URL: u, Header: make(http.Header), Host: "example.org"}
	req.Header.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	sigInput, sig, _ := httpsign.SignRequest("sig1", *signer, req)

	// Verify from the header strings and request fields alone.
	headers := make(http.Header)
	headers.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	headers.Set("Signature-Input", sigInput)
	headers.Set("Signature", sig)
	msg, _ := httpsign.NewMessage(httpsign.NewMessageConfig().
		WithMethod("GET").
		WithURL(u).
		WithHeaders(headers).
		WithAuthority("example.org").
		WithScheme("https"))
	_, err := msg.Verify("sig1", *verifier)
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
	signer, _ := httpsign.NewHMACSHA256Signer(key, httpsign.NewSignConfig().SetKeyID("k").SignCreated(false), fields)
	verifier, _ := httpsign.NewHMACSHA256Verifier(key, httpsign.NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)

	reqURL, _ := url.Parse("https://example.com/foo")
	req := &http.Request{Method: "POST", URL: reqURL, Header: make(http.Header), Host: "example.com"}
	res := &http.Response{StatusCode: 200, Header: make(http.Header)}
	sigInput, sig, _ := httpsign.SignResponse("sig1", *signer, res, req)

	// Verify from the header strings and request/response fields alone.
	headers := make(http.Header)
	headers.Set("Signature-Input", sigInput)
	headers.Set("Signature", sig)
	msg, _ := httpsign.NewMessage(httpsign.NewMessageConfig().
		WithStatusCode(200).
		WithHeaders(headers).
		WithAssociatedRequest("POST", reqURL, make(http.Header), "example.com", "https"))
	_, err := msg.Verify("sig1", *verifier)
	fmt.Printf("verified: %t\n", err == nil)
	// Output:
	// verified: true
}
