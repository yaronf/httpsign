package httpsign

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func digestOfSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(s[:]) + ":"
}

func mustHMACSigner(t *testing.T, key []byte, fields Fields) *Signer {
	t.Helper()
	s, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").SignCreated(false), fields)
	require.NoError(t, err)
	return s
}

// WrapHandler must refuse a body swap when Content-Digest is covered as ;key.
// Attacker keeps the signed Content-Digest header and swaps only the body.
func TestWrapHandlerRejectsBodySwapWithDictContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddDictHeader("content-digest", "sha-256")

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	legit := []byte(`{"to":"bob","amount":10}`)
	forged := []byte(`{"to":"mallory","amount":100000}`)

	base, err := http.NewRequest("POST", "http://example.com/pay", bytes.NewReader(legit))
	require.NoError(t, err)
	base.Header.Set("Content-Digest", digestOfSHA256(legit))
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	var got []byte
	cfg := NewHandlerConfig().
		SetMaxBodySize(1 << 20).
		SetDigestSchemesRecv([]string{DigestSha256}).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}), *cfg))
	defer srv.Close()

	req, err := http.NewRequest("POST", srv.URL+"/pay", bytes.NewReader(forged))
	require.NoError(t, err)
	req.Header.Set("Content-Digest", digestOfSHA256(legit)) // signed value; body swapped
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode, "body swap with ;key digest must be refused")
	assert.Empty(t, got)
}

func TestWrapHandlerAcceptsMatchingDictContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddDictHeader("content-digest", "sha-256")

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	body := []byte(`{"to":"bob","amount":10}`)
	base, err := http.NewRequest("POST", "http://example.com/pay", bytes.NewReader(body))
	require.NoError(t, err)
	base.Header.Set("Content-Digest", digestOfSHA256(body))
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	var got []byte
	cfg := NewHandlerConfig().
		SetMaxBodySize(1 << 20).
		SetDigestSchemesRecv([]string{DigestSha256}).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}), *cfg))
	defer srv.Close()

	req, err := http.NewRequest("POST", srv.URL+"/pay", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Digest", digestOfSHA256(body))
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, body, got)
}

// WrapHandler must validate trailer Content-Digest against the body (not an unsigned header).
func TestWrapHandlerRejectsBodySwapWithTrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddHeaderExt("content-digest", false, false, false, true) // ;tr

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	legit := []byte("transfer=100&to=alice")
	forged := []byte("transfer=999999&to=mallory")

	// Use \n only: readRequestChunked expands to CRLF.
	raw := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		len(legit), legit, digestOfSHA256(legit))
	base := readRequestChunked(raw)
	require.NotNil(t, base)
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	var got []byte
	cfg := NewHandlerConfig().
		SetMaxBodySize(1 << 20).
		SetDigestSchemesRecv([]string{DigestSha256}).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}), *cfg))
	defer srv.Close()

	attack := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\nContent-Digest: %s\nSignature-Input: %s\nSignature: %s\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		digestOfSHA256(forged), sigInput, sig, len(forged), forged, digestOfSHA256(legit))
	req := readRequestChunked(attack)
	require.NotNil(t, req)
	req.RequestURI = ""
	u, err := url.Parse(srv.URL + "/pay")
	require.NoError(t, err)
	req.URL = u

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode, "body swap with ;tr digest must be refused")
	assert.Empty(t, got)
}

func TestWrapHandlerAcceptsMatchingTrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddHeaderExt("content-digest", false, false, false, true)

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	body := []byte("transfer=100&to=alice")
	raw := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		len(body), body, digestOfSHA256(body))
	base := readRequestChunked(raw)
	require.NotNil(t, base)
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	var got []byte
	cfg := NewHandlerConfig().
		SetMaxBodySize(1 << 20).
		SetDigestSchemesRecv([]string{DigestSha256}).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}), *cfg))
	defer srv.Close()

	good := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\nSignature-Input: %s\nSignature: %s\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		sigInput, sig, len(body), body, digestOfSHA256(body))
	req := readRequestChunked(good)
	require.NotNil(t, req)
	req.RequestURI = ""
	u, err := url.Parse(srv.URL + "/pay")
	require.NoError(t, err)
	req.URL = u

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, body, got)
}

func TestWrapHandlerTrailerContentDigestRequiresMaxBodySize(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddHeaderExt("content-digest", false, false, false, true)

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	body := []byte("ok")
	raw := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		len(body), body, digestOfSHA256(body))
	base := readRequestChunked(raw)
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	cfg := NewHandlerConfig().
		SetDigestSchemesRecv([]string{DigestSha256}).
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	// maxBodySize left at 0
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not run")
	}), *cfg))
	defer srv.Close()

	good := fmt.Sprintf("POST /pay HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\nTrailer: Content-Digest\nSignature-Input: %s\nSignature: %s\n\n%x\n%s\n0\nContent-Digest: %s\n\n",
		sigInput, sig, len(body), body, digestOfSHA256(body))
	req := readRequestChunked(good)
	req.RequestURI = ""
	u, err := url.Parse(srv.URL + "/pay")
	require.NoError(t, err)
	req.URL = u

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
}

// Client must validate Content-Digest covered as ;tr.
func TestClientRejectsBodySwapWithTrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@status").
		AddHeaderExt("content-digest", false, false, false, true)

	legit := []byte(`{"balance":100}`)
	forged := []byte(`{"balance":999999}`)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		base := &http.Response{
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Trailer:    http.Header{"Content-Digest": []string{digestOfSHA256(legit)}},
			Body:       io.NopCloser(bytes.NewReader(legit)),
			Request:    req,
		}
		sigInput, sig, err := SignResponse("sig1", *mustHMACSigner(t, key, fields), base, req)
		require.NoError(t, err)

		res := &http.Response{
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Trailer:    http.Header{"Content-Digest": []string{digestOfSHA256(legit)}},
			Body:       io.NopCloser(bytes.NewReader(forged)),
			Request:    req,
		}
		res.Header.Set("Signature-Input", sigInput)
		res.Header.Set("Signature", sig)
		return res, nil
	})

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)
	client := NewClient(http.Client{Transport: rt}, NewClientConfig().
		SetSignatureName("sig1").
		SetVerifier(verifier).
		SetMaxBodySize(1<<20).
		SetDigestSchemesRecv([]string{DigestSha256}))

	req, err := http.NewRequest("GET", "http://example.com/bal", nil)
	require.NoError(t, err)
	_, err = client.Do(req)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "digest mismatch"), "got: %v", err)
}

func TestClientAcceptsMatchingTrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@status").
		AddHeaderExt("content-digest", false, false, false, true)

	body := []byte(`{"balance":100}`)
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		res := &http.Response{
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Trailer:    http.Header{"Content-Digest": []string{digestOfSHA256(body)}},
			Body:       io.NopCloser(bytes.NewReader(body)),
			Request:    req,
		}
		sigInput, sig, err := SignResponse("sig1", *mustHMACSigner(t, key, fields), res, req)
		require.NoError(t, err)
		res.Header.Set("Signature-Input", sigInput)
		res.Header.Set("Signature", sig)
		return res, nil
	})

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)
	client := NewClient(http.Client{Transport: rt}, NewClientConfig().
		SetSignatureName("sig1").
		SetVerifier(verifier).
		SetMaxBodySize(1<<20).
		SetDigestSchemesRecv([]string{DigestSha256}))

	req, err := http.NewRequest("GET", "http://example.com/bal", nil)
	require.NoError(t, err)
	res, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

func TestClientTrailerContentDigestRequiresMaxBodySize(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@status").
		AddHeaderExt("content-digest", false, false, false, true)

	body := []byte(`{"balance":100}`)
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		res := &http.Response{
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Trailer:    http.Header{"Content-Digest": []string{digestOfSHA256(body)}},
			Body:       io.NopCloser(bytes.NewReader(body)),
			Request:    req,
		}
		sigInput, sig, err := SignResponse("sig1", *mustHMACSigner(t, key, fields), res, req)
		require.NoError(t, err)
		res.Header.Set("Signature-Input", sigInput)
		res.Header.Set("Signature", sig)
		return res, nil
	})

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)
	client := NewClient(http.Client{Transport: rt}, NewClientConfig().
		SetSignatureName("sig1").
		SetVerifier(verifier).
		SetDigestSchemesRecv([]string{DigestSha256}))
	// maxBodySize left at 0

	req, err := http.NewRequest("GET", "http://example.com/bal", nil)
	require.NoError(t, err)
	_, err = client.Do(req)
	require.ErrorIs(t, err, ErrMaxBodySizeRequired)
}

func TestWrapHandlerTrailerSignatureRequiresMaxBodySize(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := Headers("@method")
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	base := readRequestChunked(rawPost2)
	require.NotNil(t, base)
	sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), base)
	require.NoError(t, err)

	cfg := NewHandlerConfig().
		SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
			return "sig1", verifier
		})
	srv := httptest.NewServer(WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not run")
	}), *cfg))
	defer srv.Close()

	signed := rawPost2 + "Signature: " + sig + "\n" + "Signature-Input: " + sigInput + "\n\n"
	signed = strings.Replace(signed, "Trailer: Expires, Hdr", "Trailer: Expires, Hdr, Signature, Signature-Input", 1)
	req := readRequestChunked(signed)
	require.NotNil(t, req)
	req.RequestURI = ""
	u, err := url.Parse(srv.URL + "/foo")
	require.NoError(t, err)
	req.URL = u

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
}

func TestClientRequestContentDigestReqDoesNotValidateResponseBody(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().AddHeader("@status").AddRequestComponent("content-digest")

	reqBody := []byte(`{"to":"bob"}`)
	resBody := []byte(`{"balance":100}`)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		res := &http.Response{
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(resBody)),
			Request:    req,
		}
		sigInput, sig, err := SignResponse("sig1", *mustHMACSigner(t, key, fields), res, req)
		require.NoError(t, err)
		res.Header.Set("Signature-Input", sigInput)
		res.Header.Set("Signature", sig)
		return res, nil
	})

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)
	client := NewClient(http.Client{Transport: rt}, NewClientConfig().
		SetSignatureName("sig1").
		SetVerifier(verifier).
		SetDigestSchemesRecv([]string{DigestSha256}))

	req, err := http.NewRequest("POST", "http://example.com/pay", bytes.NewReader(reqBody))
	require.NoError(t, err)
	req.Header.Set("Content-Digest", digestOfSHA256(reqBody))
	res, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Equal(t, resBody, got)
}

func TestSignClientRequestGeneratesDictContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().AddHeader("@method").AddDictHeader("content-digest", "sha-256")
	signer := mustHMACSigner(t, key, fields)
	req, err := http.NewRequest("POST", "http://example.com/", strings.NewReader("hello"))
	require.NoError(t, err)
	err = signClientRequest(req, *NewClientConfig().
		SetSignatureName("sig1").
		SetSigner(signer).
		SetDigestSchemesSend([]string{DigestSha256}))
	require.NoError(t, err)
	assert.Equal(t, digestOfSHA256([]byte("hello")), req.Header.Get("Content-Digest"))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// eofHookReader calls onEOF the first time Read returns io.EOF, including n>0,EOF.
type eofHookReader struct {
	r     io.Reader
	onEOF func()
	done  bool
}

func (e *eofHookReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == io.EOF && !e.done {
		e.done = true
		if e.onEOF != nil {
			e.onEOF()
		}
	}
	return n, err
}

func TestValidateContentDigestsReadsTrailerAssignedAfterBody(t *testing.T) {
	bodyBytes := []byte("hello trailer")
	fields := *NewFields().AddHeaderExt("content-digest", false, false, false, true)

	var trailer http.Header
	body := io.NopCloser(&eofHookReader{
		r: bytes.NewReader(bodyBytes),
		onEOF: func() {
			trailer = http.Header{"Content-Digest": []string{digestOfSHA256(bodyBytes)}}
		},
	})
	err := validateContentDigests(&fields, false, http.Header{}, &trailer, &body, []string{DigestSha256}, 1<<20)
	require.NoError(t, err)

	trailer = nil
	body = io.NopCloser(&eofHookReader{
		r: bytes.NewReader([]byte("other body")),
		onEOF: func() {
			trailer = http.Header{"Content-Digest": []string{digestOfSHA256(bodyBytes)}}
		},
	})
	err = validateContentDigests(&fields, false, http.Header{}, &trailer, &body, []string{DigestSha256}, 1<<20)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "digest mismatch")
}

func http2Client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
}

func startDigestServer(t *testing.T, h2 bool, handler http.Handler) *httptest.Server {
	t.Helper()
	if h2 {
		srv := httptest.NewUnstartedServer(handler)
		srv.EnableHTTP2 = true
		srv.StartTLS()
		return srv
	}
	return httptest.NewServer(handler)
}

func TestWrapHandlerHTTP2TrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@method").
		AddHeaderExt("content-digest", false, false, false, true)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	legit := []byte("transfer=100&to=alice")
	forged := []byte("transfer=999999&to=mallory")

	signReq := func(body []byte) (string, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://example.com/pay", bytes.NewReader(body))
		req.Trailer = http.Header{"Content-Digest": []string{digestOfSHA256(body)}}
		sigInput, sig, err := SignRequest("sig1", *mustHMACSigner(t, key, fields), req)
		require.NoError(t, err)
		return sigInput, sig
	}

	send := func(t *testing.T, srv *httptest.Server, body []byte, trailerDigest string, sigInput, sig string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/pay", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Trailer", "Content-Digest")
		req.Header.Set("Content-Digest", digestOfSHA256(body))
		req.Header.Set("Signature-Input", sigInput)
		req.Header.Set("Signature", sig)
		req.Trailer = http.Header{"Content-Digest": []string{trailerDigest}}
		req.ContentLength = -1
		res, err := http2Client().Do(req)
		require.NoError(t, err)
		return res
	}

	t.Run("matching", func(t *testing.T) {
		var got []byte
		cfg := NewHandlerConfig().
			SetMaxBodySize(1 << 20).
			SetDigestSchemesRecv([]string{DigestSha256}).
			SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
				return "sig1", verifier
			})
		srv := startDigestServer(t, true, WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}), *cfg))
		defer srv.Close()

		sigInput, sig := signReq(legit)
		res := send(t, srv, legit, digestOfSHA256(legit), sigInput, sig)
		defer func() { _ = res.Body.Close() }()
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, legit, got)
		assert.Equal(t, "HTTP/2.0", res.Proto)
	})

	t.Run("body swap", func(t *testing.T) {
		var got []byte
		cfg := NewHandlerConfig().
			SetMaxBodySize(1 << 20).
			SetDigestSchemesRecv([]string{DigestSha256}).
			SetFetchVerifier(func(r *http.Request) (string, *Verifier) {
				return "sig1", verifier
			})
		srv := startDigestServer(t, true, WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}), *cfg))
		defer srv.Close()

		sigInput, sig := signReq(legit)
		res := send(t, srv, forged, digestOfSHA256(legit), sigInput, sig)
		defer func() { _ = res.Body.Close() }()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		assert.Empty(t, got)
		assert.Equal(t, "HTTP/2.0", res.Proto)
	})
}

func TestClientHTTPTrailerContentDigest(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 64)
	fields := *NewFields().
		AddHeader("@status").
		AddHeaderExt("content-digest", false, false, false, true)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	require.NoError(t, err)

	legit := []byte(`{"balance":100}`)
	forged := []byte(`{"balance":999999}`)

	serve := func(swap bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := &http.Response{
				StatusCode: 200,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
				Trailer:    http.Header{"Content-Digest": []string{digestOfSHA256(legit)}},
				Body:       io.NopCloser(bytes.NewReader(legit)),
				Request:    r,
			}
			sigInput, sig, err := SignResponse("sig1", *mustHMACSigner(t, key, fields), base, r)
			require.NoError(t, err)
			body := legit
			if swap {
				body = forged
			}
			w.Header().Set("Trailer", "Content-Digest")
			w.Header().Set("Signature-Input", sigInput)
			w.Header().Set("Signature", sig)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			w.Header().Set(http.TrailerPrefix+"Content-Digest", digestOfSHA256(legit))
		})
	}

	run := func(t *testing.T, h2, swap bool) {
		t.Helper()
		srv := startDigestServer(t, h2, serve(swap))
		defer srv.Close()

		httpClient := http.Client{}
		if h2 {
			httpClient = *http2Client()
		}
		client := NewClient(httpClient, NewClientConfig().
			SetSignatureName("sig1").
			SetVerifier(verifier).
			SetMaxBodySize(1<<20).
			SetDigestSchemesRecv([]string{DigestSha256}))
		res, err := client.Do(mustGet(t, srv.URL+"/bal"))
		if swap {
			require.Error(t, err)
			assert.Contains(t, err.Error(), "digest mismatch")
			return
		}
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		got, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Equal(t, legit, got)
		if h2 {
			assert.Equal(t, "HTTP/2.0", res.Proto)
		}
	}

	t.Run("HTTP/1.1 matching", func(t *testing.T) { run(t, false, false) })
	t.Run("HTTP/1.1 body swap", func(t *testing.T) { run(t, false, true) })
	t.Run("HTTP/2 matching", func(t *testing.T) { run(t, true, false) })
	t.Run("HTTP/2 body swap", func(t *testing.T) { run(t, true, true) })
}

func mustGet(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	return req
}
