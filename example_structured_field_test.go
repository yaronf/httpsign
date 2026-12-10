package httpsign_test

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"strings"

	"github.com/yaronf/httpsign"
)

// Example of covering a header with ;sf and declaring its Structured Field type separately.
func ExampleNewStructuredFieldTypes() {
	key := bytes.Repeat([]byte{0x01}, 64) // demo HMAC key (≥32 bytes)
	fields := httpsign.NewFields().AddStructuredField("example-list")
	types := httpsign.NewStructuredFieldTypes().AddList("example-list")

	// SignCreated(false) is for examples/tests only; production should leave created enabled (replay protection).
	signer, _ := httpsign.NewHMACSHA256Signer(key, httpsign.NewSignConfig().SignCreated(false), *fields)
	signer.SetStructuredFieldTypes(types)
	verifier, _ := httpsign.NewHMACSHA256Verifier(key, httpsign.NewVerifyConfig().SetVerifyCreated(false), *fields)
	verifier.SetStructuredFieldTypes(types)

	reqStr := `GET / HTTP/1.1
Host: example.com
Example-List: "a", "b"

`
	req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(reqStr)))
	sigInput, sig, _ := httpsign.SignRequest("sig1", *signer, req)
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	err := httpsign.VerifyRequest("sig1", *verifier, req)
	fmt.Printf("verified: %t", err == nil)
	// Output: verified: true
}
