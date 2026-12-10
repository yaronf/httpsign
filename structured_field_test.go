package httpsign

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sfTestSignConfig is for tests only: SignCreated(false) omits created (replay risk in production).
func sfTestSignConfig() *SignConfig {
	return NewSignConfig().SignCreated(false).SetKeyID("k")
}

func sfTestVerifyConfig() *VerifyConfig {
	return NewVerifyConfig().SetVerifyCreated(false).SetKeyID("k")
}

func TestStructuredFieldDictionaryRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredField("example-dict")
	types := NewStructuredFieldTypes().AddDictionary("example-dict")
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(types)
	verifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	verifier.SetStructuredFieldTypes(types)

	req := readRequest(`GET / HTTP/1.1
Host: example.com
Example-Dict: a=1,    b=2;x=1;y=2,   c=(a   b   c)

`)
	sigInput, sig, base, err := signRequestDebug("sig1", *signer, req)
	require.NoError(t, err)
	assert.Equal(t, "sig1=(\"example-dict\";sf);alg=\"hmac-sha256\";keyid=\"k\"", sigInput)
	assert.Contains(t, base, "\"example-dict\";sf: a=1, b=2;x=1;y=2, c=(a b c)\n")

	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	require.NoError(t, VerifyRequest("sig1", *verifier, req))
}

func TestStructuredFieldListRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredField("example-list")
	types := NewStructuredFieldTypes().AddList("example-list")
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(types)
	verifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	verifier.SetStructuredFieldTypes(types)

	req := readRequest(`GET / HTTP/1.1
Host: example.com
Example-List: "a", "b", "c"

`)
	sigInput, sig, base, err := signRequestDebug("sig1", *signer, req)
	require.NoError(t, err)
	assert.Equal(t, "sig1=(\"example-list\";sf);alg=\"hmac-sha256\";keyid=\"k\"", sigInput)
	assert.Contains(t, base, "\"example-list\";sf: \"a\", \"b\", \"c\"\n")

	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	require.NoError(t, VerifyRequest("sig1", *verifier, req))
}

func TestStructuredFieldItemRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredField("example-item")
	types := NewStructuredFieldTypes().AddItem("example-item")
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(types)
	verifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	verifier.SetStructuredFieldTypes(types)

	req := readRequest(`GET / HTTP/1.1
Host: example.com
Example-Item: 1

`)
	sigInput, sig, base, err := signRequestDebug("sig1", *signer, req)
	require.NoError(t, err)
	assert.Equal(t, "sig1=(\"example-item\";sf);alg=\"hmac-sha256\";keyid=\"k\"", sigInput)
	assert.Contains(t, base, "\"example-item\";sf: 1\n")

	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	require.NoError(t, VerifyRequest("sig1", *verifier, req))
}

func TestStructuredFieldAmbiguousTokenList(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	raw := `GET / HTTP/1.1
Host: example.com
Example-SF: foo, bar, foo

`
	fields := *NewFields().AddStructuredField("example-sf")
	listSigner, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	listSigner.SetStructuredFieldTypes(NewStructuredFieldTypes().AddList("example-sf"))
	dictSigner, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	dictSigner.SetStructuredFieldTypes(NewStructuredFieldTypes().AddDictionary("example-sf"))

	_, _, listBase, err := signRequestDebug("sig1", *listSigner, readRequest(raw))
	require.NoError(t, err)
	_, _, dictBase, err := signRequestDebug("sig1", *dictSigner, readRequest(raw))
	require.NoError(t, err)

	assert.Contains(t, listBase, "\"example-sf\";sf: foo, bar, foo\n")
	assert.Contains(t, dictBase, "\"example-sf\";sf: foo, bar\n")
	assert.NotEqual(t, listBase, dictBase)
}

func TestStructuredFieldVerifyKindMustMatch(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredField("example-sf")
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(NewStructuredFieldTypes().AddList("example-sf"))

	listVerifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	listVerifier.SetStructuredFieldTypes(NewStructuredFieldTypes().AddList("example-sf"))
	dictVerifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	dictVerifier.SetStructuredFieldTypes(NewStructuredFieldTypes().AddDictionary("example-sf"))

	req := readRequest(`GET / HTTP/1.1
Host: example.com
Example-SF: foo, bar, foo

`)
	sigInput, sig, _, err := signRequestDebug("sig1", *signer, req)
	require.NoError(t, err)
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)

	require.NoError(t, VerifyRequest("sig1", *listVerifier, req))
	require.Error(t, VerifyRequest("sig1", *dictVerifier, req))
}

func TestStructuredFieldMissingTypesFailClosed(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredField("example-dict")
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	// No SetStructuredFieldTypes
	req := readRequest(`GET / HTTP/1.1
Host: example.com
Example-Dict: a=1, b=2

`)
	_, _, _, err = signRequestDebug("sig1", *signer, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing structured field type")
}

func TestStructuredFieldTypesOrthogonalToRequired(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	// Signer covers a and b; verifier only requires a, but types both (orthogonal).
	signFields := *NewFields().AddStructuredField("a").AddStructuredField("b")
	verifyFields := *NewFields().AddStructuredField("a")
	types := NewStructuredFieldTypes().AddDictionary("a").AddDictionary("b")

	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), signFields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(types)
	verifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), verifyFields)
	require.NoError(t, err)
	verifier.SetStructuredFieldTypes(types)

	req := readRequest(`GET / HTTP/1.1
Host: example.com
A: x=1
B: y=2

`)
	sigInput, sig, _, err := signRequestDebug("sig1", *signer, req)
	require.NoError(t, err)
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)
	require.NoError(t, VerifyRequest("sig1", *verifier, req))
}

func TestStructuredFieldListWithReq(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 64)
	fields := *NewFields().AddStructuredFieldExt("example-list", false, true, false)
	types := NewStructuredFieldTypes().AddListExt("example-list", true, false)
	signer, err := NewHMACSHA256Signer(key, sfTestSignConfig(), fields)
	require.NoError(t, err)
	signer.SetStructuredFieldTypes(types)
	verifier, err := NewHMACSHA256Verifier(key, sfTestVerifyConfig(), fields)
	require.NoError(t, err)
	verifier.SetStructuredFieldTypes(types)

	assoc := readRequest(`GET / HTTP/1.1
Host: example.com
Example-List: "a", "b"

`)
	res := readResponse(httpres2)
	sigInput, sig, base, err := signResponseDebug("sig1", *signer, res, assoc)
	require.NoError(t, err)
	assert.Contains(t, sigInput, "\"example-list\";sf;req")
	assert.Contains(t, base, "\"example-list\";sf;req: \"a\", \"b\"\n")

	res.Header.Set("Signature-Input", sigInput)
	res.Header.Set("Signature", sig)
	require.NoError(t, VerifyResponse("sig1", *verifier, res, assoc))

	// Plain AddList (no req) must not satisfy a ;req component.
	signer.SetStructuredFieldTypes(NewStructuredFieldTypes().AddList("example-list"))
	_, _, _, err = signResponseDebug("sig1", *signer, res, assoc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing structured field type")
}

func TestCanonicalizeStructuredFieldErrors(t *testing.T) {
	_, err := canonicalizeStructuredField("x", []string{"not a dict {"}, SFDictionary)
	require.Error(t, err)
	_, err = canonicalizeStructuredField("x", []string{"a=1"}, SFList)
	require.Error(t, err)
	_, err = canonicalizeStructuredField("x", []string{"a, b"}, SFItem)
	require.Error(t, err)
}
