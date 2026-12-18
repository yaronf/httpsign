package httpsign

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// byteCounter counts bytes read from r.
type byteCounter struct {
	r io.Reader
	n int64
}

func (b *byteCounter) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	return n, err
}

func unreadBody(n int) *byteCounter {
	return &byteCounter{r: strings.NewReader(strings.Repeat("x", n))}
}

func TestRequestDetailsDoesNotReadBody(t *testing.T) {
	body := unreadBody(1 << 20)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))

	_, err := RequestDetails("sig1", req)
	assert.ErrorIs(t, err, ErrSignatureNotInHeaders)
	assert.Equal(t, int64(0), body.n)

	_, err = RequestDetailsWithTrailers("sig1", req, 0)
	assert.ErrorIs(t, err, ErrMaxBodySizeRequired)
	assert.Equal(t, int64(0), body.n)

	_, err = RequestDetailsWithTrailers("sig1", req, -1)
	assert.ErrorIs(t, err, ErrMaxBodySizeRequired)
	assert.Equal(t, int64(0), body.n)
}

func TestRequestDetailsWithTrailersCapsBody(t *testing.T) {
	const max int64 = 100
	body := unreadBody(1 << 20)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))

	_, err := RequestDetailsWithTrailers("sig1", req, max)
	assert.ErrorIs(t, err, errBodyExceedsMaxSize)
	assert.Equal(t, max+1, body.n)
}

func TestRequestDetailsWithTrailersReadsWithinMax(t *testing.T) {
	const max int64 = 100
	body := unreadBody(40)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))

	_, err := RequestDetailsWithTrailers("sig1", req, max)
	assert.ErrorIs(t, err, ErrSignatureNotInHeaders)
	assert.Equal(t, int64(40), body.n)
}

func TestRequestDetailsWithTrailersSkipsBodyWhenHeaderPresent(t *testing.T) {
	req := readRequest(httpreq1p256)
	body := unreadBody(1000)
	req.Body = io.NopCloser(body)

	details, err := RequestDetailsWithTrailers("sig1", req, 100)
	require.NoError(t, err)
	require.NotNil(t, details.KeyID)
	assert.Equal(t, "test-key-ecc-p256", *details.KeyID)
	assert.Equal(t, int64(0), body.n)
}

func TestRequestDetailsWithTrailersFindsTrailerSignature(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "@method", "content-type")
	key, err := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	require.NoError(t, err)
	signer, err := NewHMACSHA256Signer(key, config, fields)
	require.NoError(t, err)
	req := readRequest(rawPost2)
	sigInput, sig, err := SignRequest("sig1", *signer, req)
	require.NoError(t, err)
	signed := rawPost2 + "Signature: " + sig + "\n" + "Signature-Input: " + sigInput + "\n\n"
	signed = strings.Replace(signed, "Trailer: Expires, Hdr", "Trailer: Expires, Hdr, Signature, Signature-Input", 1)
	req2 := readRequestChunked(signed)

	_, err = RequestDetails("sig1", req2)
	assert.ErrorIs(t, err, ErrSignatureNotInHeaders)

	req2 = readRequestChunked(signed)
	details, err := RequestDetailsWithTrailers("sig1", req2, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, details.KeyID)
	assert.Equal(t, "test-shared-secret", *details.KeyID)

	req2 = readRequestChunked(signed)
	names, err := RequestSignatureNamesWithTrailers(req2, 1<<20)
	require.NoError(t, err)
	assert.Equal(t, []string{"sig1"}, names)
}

func TestResponseDetailsDoesNotReadBody(t *testing.T) {
	body := unreadBody(1 << 20)
	res := &http.Response{Header: http.Header{}, Body: io.NopCloser(body)}

	_, err := ResponseDetails("sig1", res)
	assert.ErrorIs(t, err, ErrSignatureNotInHeaders)
	assert.Equal(t, int64(0), body.n)

	_, err = ResponseDetailsWithTrailers("sig1", res, 0)
	assert.ErrorIs(t, err, ErrMaxBodySizeRequired)
	assert.Equal(t, int64(0), body.n)

	body = unreadBody(1 << 20)
	res.Body = io.NopCloser(body)
	_, err = ResponseDetailsWithTrailers("sig1", res, 100)
	assert.ErrorIs(t, err, errBodyExceedsMaxSize)
	assert.Equal(t, int64(101), body.n)
}

func TestSignatureNamesWithTrailersTrueDoesNotReadBody(t *testing.T) {
	body := unreadBody(1 << 20)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))

	_, err := RequestSignatureNames(req, true)
	assert.ErrorIs(t, err, ErrTrailersRequireMaxBodySize)
	assert.Equal(t, int64(0), body.n)

	_, err = RequestSignatureNamesWithTrailers(req, 0)
	assert.ErrorIs(t, err, ErrMaxBodySizeRequired)
	assert.Equal(t, int64(0), body.n)

	_, err = RequestSignatureNamesWithTrailers(req, 100)
	assert.ErrorIs(t, err, errBodyExceedsMaxSize)
	assert.Equal(t, int64(101), body.n)

	body = unreadBody(1 << 20)
	res := &http.Response{Header: http.Header{}, Body: io.NopCloser(body)}
	_, err = ResponseSignatureNames(res, true)
	assert.ErrorIs(t, err, ErrTrailersRequireMaxBodySize)
	assert.Equal(t, int64(0), body.n)

	_, err = ResponseSignatureNamesWithTrailers(res, 0)
	assert.ErrorIs(t, err, ErrMaxBodySizeRequired)
	assert.Equal(t, int64(0), body.n)

	_, err = ResponseSignatureNamesWithTrailers(res, 80)
	assert.ErrorIs(t, err, errBodyExceedsMaxSize)
	assert.Equal(t, int64(81), body.n)
}

func TestWrapHandlerLargeBodyNoSignatureHeaders(t *testing.T) {
	const handlerMax int64 = 100
	body := unreadBody(1 << 20)
	var handlerCalled bool
	config := NewHandlerConfig().
		SetLogger(nil).
		SetMaxBodySize(handlerMax).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			verifier, _ := NewHMACSHA256Verifier(bytes.Repeat([]byte{1}, 64),
				NewVerifyConfig().SetMaxBodySize(50), Headers("@method"))
			return "sig1", verifier
		})
	h := WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
	}), *config)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))
	h.ServeHTTP(rec, req)

	assert.False(t, handlerCalled)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, handlerMax+1, body.n)
}

// Handler max alone must bound the no-signature-header path even when the Verifier has no max.
func TestWrapHandlerLargeBodyHandlerMaxOnly(t *testing.T) {
	const handlerMax int64 = 100
	body := unreadBody(1 << 20)
	config := NewHandlerConfig().
		SetLogger(nil).
		SetMaxBodySize(handlerMax).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			verifier, _ := NewHMACSHA256Verifier(bytes.Repeat([]byte{1}, 64),
				NewVerifyConfig(), Headers("@method"))
			return "sig1", verifier
		})
	h := WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	}), *config)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, handlerMax+1, body.n)
}

func TestWrapHandlerUnlimitedPreCheckHonorsVerifierMax(t *testing.T) {
	const verifierMax int64 = 80
	body := unreadBody(1 << 20)
	// computeDigest off: unknown signed coverage is not a digest concern; Verify* still bounds the body.
	config := NewHandlerConfig().
		SetLogger(nil).
		SetComputeDigest(false).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			verifier, _ := NewHMACSHA256Verifier(bytes.Repeat([]byte{1}, 64),
				NewVerifyConfig().SetMaxBodySize(verifierMax), Headers("@method"))
			return "sig1", verifier
		})
	h := WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	}), *config)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, verifierMax+1, body.n)
}

func TestWrapHandlerMissingSignatureHeadersFailsClosedWhenDigestEnabled(t *testing.T) {
	body := unreadBody(1 << 20)
	config := NewHandlerConfig().
		SetLogger(nil).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			verifier, _ := NewHMACSHA256Verifier(bytes.Repeat([]byte{1}, 64),
				NewVerifyConfig().SetMaxBodySize(80), Headers("@method"))
			return "sig1", verifier
		})
	h := WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	}), *config)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/foo", io.NopCloser(body))
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, int64(0), body.n)
}
