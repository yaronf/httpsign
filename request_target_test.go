package httpsign

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func readRawRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRequestTargetAndPathFromWire(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		wantRT   string
		wantPath string
	}{
		{
			name:     "unescaped braces in origin-form",
			raw:      "GET /a{b}?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "/a{b}?x=1",
			wantPath: "/a{b}",
		},
		{
			name:     "escaped slash preserved",
			raw:      "GET /a%2Fb HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "/a%2Fb",
			wantPath: "/a%2Fb",
		},
		{
			name:     "CONNECT authority-form",
			raw:      "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			wantRT:   "example.com:443",
			wantPath: "/",
		},
		{
			name:     "absolute-form",
			raw:      "GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "http://example.com/p?q=1",
			wantPath: "/p",
		},
		{
			name:     "asterisk-form",
			raw:      "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "*",
			wantPath: "*",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := readRawRequest(t, tc.raw)
			msg, err := parseRequest(req, false, 0, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := msg.derived["@request-target"]; got != tc.wantRT {
				t.Fatalf("@request-target = %q, want %q", got, tc.wantRT)
			}
			if got := msg.derived["@path"]; got != tc.wantPath {
				t.Fatalf("@path = %q, want %q", got, tc.wantPath)
			}
		})
	}
}

func TestScPathUsesRawPathNotReEncode(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest("GET", "https://example.com/a{b}", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := parseRequest(req, false, 0, "https")
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.derived["@path"]; got != "/a{b}" {
		t.Fatalf("@path = %q, want /a{b}", got)
	}
	if got := msg.derived["@request-target"]; got != "/a{b}" {
		t.Fatalf("@request-target = %q, want /a{b}", got)
	}
}

func TestConnectRequestTargetWithoutRequestURI(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest("CONNECT", "http://example.com:443/", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Client-built CONNECT leaves RequestURI empty; authority-form uses Host.
	if req.RequestURI != "" {
		t.Fatalf("precondition: RequestURI = %q, want empty", req.RequestURI)
	}
	msg, err := parseRequest(req, false, 0, "http")
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.derived["@request-target"]; got != "example.com:443" {
		t.Fatalf("@request-target = %q, want example.com:443", got)
	}
	if got := msg.derived["@path"]; got != "/" {
		t.Fatalf("@path = %q, want /", got)
	}
}

func TestMessageWithRequestPreservesRequestTarget(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		wantRT   string
		wantPath string
	}{
		{
			name:     "absolute-form",
			raw:      "GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "http://example.com/p?q=1",
			wantPath: "/p",
		},
		{
			name:     "CONNECT",
			raw:      "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			wantRT:   "example.com:443",
			wantPath: "/",
		},
		{
			name:     "braces",
			raw:      "GET /a{b} HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "/a{b}",
			wantPath: "/a{b}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := readRawRequest(t, tc.raw)
			msg, err := NewMessage(NewMessageConfig().WithRequest(req))
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parseMessage(msg, false, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := parsed.derived["@request-target"]; got != tc.wantRT {
				t.Fatalf("@request-target = %q, want %q", got, tc.wantRT)
			}
			if got := parsed.derived["@path"]; got != tc.wantPath {
				t.Fatalf("@path = %q, want %q", got, tc.wantPath)
			}
		})
	}
}

func TestWithRequestTargetOnHandBuiltMessage(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("http://example.com/p?q=1")
	if err != nil {
		t.Fatal(err)
	}
	// Without RequestURI, absolute-form cannot be recovered from the URL alone.
	msgFallback, err := NewMessage(NewMessageConfig().
		WithMethod("GET").
		WithURL(u).
		WithHeaders(http.Header{}).
		WithAuthority("example.com").
		WithScheme("http"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseMessage(msgFallback, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.derived["@request-target"]; got != "/p?q=1" {
		t.Fatalf("fallback @request-target = %q, want /p?q=1", got)
	}

	msgAbs, err := NewMessage(NewMessageConfig().
		WithMethod("GET").
		WithURL(u).
		WithHeaders(http.Header{}).
		WithAuthority("example.com").
		WithScheme("http").
		WithRequestTarget("http://example.com/p?q=1"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = parseMessage(msgAbs, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.derived["@request-target"]; got != "http://example.com/p?q=1" {
		t.Fatalf("explicit @request-target = %q, want absolute-form", got)
	}
}

func TestSignVerifyRequestTargetRoundTrip(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 64)
	cases := []struct {
		name   string
		raw    string
		wantRT string
	}{
		{
			name:   "CONNECT binds destination",
			raw:    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			wantRT: "example.com:443",
		},
		{
			name:   "absolute-form",
			raw:    "GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT: "http://example.com/p?q=1",
		},
		{
			name:   "braces in path",
			raw:    "GET /a{b}?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT: "/a{b}?x=1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fields := Headers("@method", "@request-target", "@path")
			signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), fields)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
			if err != nil {
				t.Fatal(err)
			}
			req := readRawRequest(t, tc.raw)
			sigInput, sig, base, err := signRequestDebug("sig1", *signer, req)
			if err != nil {
				t.Fatal(err)
			}
			wantLine := "\"@request-target\": " + tc.wantRT
			if !strings.Contains(base, wantLine) {
				t.Fatalf("signature base missing %q\nbase:\n%s", wantLine, base)
			}
			req.Header.Set("Signature-Input", sigInput)
			req.Header.Set("Signature", sig)
			if err := VerifyRequest("sig1", *verifier, req); err != nil {
				t.Fatalf("VerifyRequest: %v", err)
			}
			// Message path must agree.
			msg, err := NewMessage(NewMessageConfig().WithRequest(req))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := msg.Verify("sig1", *verifier); err != nil {
				t.Fatalf("Message.Verify: %v", err)
			}
		})
	}
}

func TestAssociatedRequestTargetViaReq(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{2}, 64)
	cases := []struct {
		name   string
		raw    string
		wantRT string
		wantPath string
	}{
		{
			name:     "absolute-form ;req",
			raw:      "GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "http://example.com/p?q=1",
			wantPath: "/p",
		},
		{
			name:     "CONNECT ;req",
			raw:      "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
			wantRT:   "evil.example:443",
			wantPath: "/",
		},
		{
			name:     "braces ;req",
			raw:      "GET /a{b} HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantRT:   "/a{b}",
			wantPath: "/a{b}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := readRawRequest(t, tc.raw)
			res := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}
			fields := *NewFields().
				AddHeader("@status").
				AddRequestComponent("@request-target").
				AddRequestComponent("@path")
			signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), fields)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
			if err != nil {
				t.Fatal(err)
			}
			sigInput, sig, base, err := signResponseDebug("sig1", *signer, res, req)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(base, "\"@request-target\";req: "+tc.wantRT) {
				t.Fatalf("base missing @request-target;req %q\nbase:\n%s", tc.wantRT, base)
			}
			if !strings.Contains(base, "\"@path\";req: "+tc.wantPath) {
				t.Fatalf("base missing @path;req %q\nbase:\n%s", tc.wantPath, base)
			}
			res.Header.Set("Signature-Input", sigInput)
			res.Header.Set("Signature", sig)
			if err := VerifyResponse("sig1", *verifier, res, req); err != nil {
				t.Fatalf("VerifyResponse: %v", err)
			}
			msg, err := NewMessage(NewMessageConfig().WithResponse(res, req))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := msg.Verify("sig1", *verifier); err != nil {
				t.Fatalf("Message.Verify with associated request: %v", err)
			}
		})
	}
}

func TestConnectReplayRejectedWhenRequestTargetCovered(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{3}, 64)
	fields := Headers("@request-target")
	signer, err := NewHMACSHA256Signer(key, NewSignConfig().SetKeyID("k").setFakeCreated(1), fields)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetKeyID("k").SetVerifyCreated(false), fields)
	if err != nil {
		t.Fatal(err)
	}
	orig := readRawRequest(t, "CONNECT good.example:443 HTTP/1.1\r\nHost: good.example:443\r\n\r\n")
	sigInput, sig, _, err := signRequestDebug("sig1", *signer, orig)
	if err != nil {
		t.Fatal(err)
	}
	// Attacker replays the signature toward a different CONNECT destination.
	replay := readRawRequest(t, "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
	replay.Header.Set("Signature-Input", sigInput)
	replay.Header.Set("Signature", sig)
	if err := VerifyRequest("sig1", *verifier, replay); err == nil {
		t.Fatal("VerifyRequest succeeded for CONNECT replay to a different host, want error")
	}
}

func TestHttptestRequestURIUsedAsRequestTarget(t *testing.T) {
	t.Parallel()
	// httptest.NewRequest fills RequestURI with the absolute URL. That becomes
	// @request-target; http.NewRequest leaves RequestURI empty (origin-form).
	req := httptest.NewRequest("GET", "http://example.com/a{b}?x=1", nil)
	if req.RequestURI == "" {
		t.Fatal("precondition: httptest.NewRequest should set RequestURI")
	}
	msg, err := parseRequest(req, false, 0, "http")
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.derived["@request-target"]; got != req.RequestURI {
		t.Fatalf("@request-target = %q, want RequestURI %q", got, req.RequestURI)
	}
	// Path still uses RawPath, not EscapedPath re-encoding.
	if got := msg.derived["@path"]; got != "/a{b}" {
		t.Fatalf("@path = %q, want /a{b}", got)
	}

	clientReq, err := http.NewRequest("GET", "http://example.com/a{b}?x=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if clientReq.RequestURI != "" {
		t.Fatalf("precondition: http.NewRequest RequestURI = %q, want empty", clientReq.RequestURI)
	}
	clientMsg, err := parseRequest(clientReq, false, 0, "http")
	if err != nil {
		t.Fatal(err)
	}
	if got := clientMsg.derived["@request-target"]; got != "/a{b}?x=1" {
		t.Fatalf("client @request-target = %q, want origin-form /a{b}?x=1", got)
	}
}
