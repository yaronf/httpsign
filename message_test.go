package httpsign_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/yaronf/httpsign"
)

func ExampleMessage_Verify() {
	config := httpsign.NewVerifyConfig().SetKeyID("my-shared-secret").SetVerifyCreated(false) // for testing only
	verifier, _ := httpsign.NewHMACSHA256Verifier(bytes.Repeat([]byte{0x77}, 64), config,
		httpsign.Headers("@authority", "Date", "@method"))
	reqStr := `GET /foo HTTP/1.1
Host: example.org
Date: Tue, 20 Apr 2021 02:07:55 GMT
Cache-Control: max-age=60
Signature-Input: sig77=("@authority" "date" "@method");alg="hmac-sha256";keyid="my-shared-secret"
Signature:       sig77=:3e9KqLP62NHfHY5OMG4036+U6tvBowZF35ALzTjpsf0=:

`
	req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(reqStr)))

	// Usual path: copy fields from *http.Request.
	msgWithRequest, _ := httpsign.NewMessage(httpsign.NewMessageConfig().WithRequest(req))
	_, err1 := msgWithRequest.Verify("sig77", *verifier)

	// Hand-built: same fields when you do not have an *http.Request.
	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	msgWithConstituents, _ := httpsign.NewMessage(httpsign.NewMessageConfig().
		WithMethod(req.Method).
		WithURL(req.URL).
		WithHeaders(req.Header).
		WithAuthority(req.Host).
		WithScheme(scheme))

	_, err2 := msgWithConstituents.Verify("sig77", *verifier)

	fmt.Printf("WithRequest: %t\n", err1 == nil)
	fmt.Printf("Constituents: %t", err2 == nil)
	// Output:
	// WithRequest: true
	// Constituents: true
}

func ExampleMessageConfig_WithResponse() {
	key := bytes.Repeat([]byte{0x42}, 64)
	fields := *httpsign.NewFields().
		AddHeader("@status").
		AddRequestComponent("@method").
		AddRequestComponent("@path")
	signer, _ := httpsign.NewHMACSHA256Signer(key, httpsign.NewSignConfig().SetKeyID("k").SignCreated(false), fields)
	verifier, _ := httpsign.NewHMACSHA256Verifier(key, httpsign.NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)

	req, _ := http.NewRequest("POST", "https://example.com/foo", nil)
	req.Host = "example.com"
	res := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
	}
	sigInput, sig, _ := httpsign.SignResponse("sig1", *signer, res, req)
	res.Header.Set("Signature-Input", sigInput)
	res.Header.Set("Signature", sig)

	// WithResponse(res, req) attaches the request for ;req components.
	msg, _ := httpsign.NewMessage(httpsign.NewMessageConfig().WithResponse(res, req))
	_, err := msg.Verify("sig1", *verifier)
	fmt.Printf("WithResponse: %t\n", err == nil)
	// Output:
	// WithResponse: true
}
