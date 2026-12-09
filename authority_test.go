package httpsign

import (
	"net/http"
	"net/url"
	"testing"
)

func TestCanonicalAuthorityEmptyPortOmitted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		scheme    string
		authority string
		want      string
	}{
		{name: "https empty port", scheme: "https", authority: "example.com:", want: "example.com"},
		{name: "http empty port", scheme: "http", authority: "example.com:", want: "example.com"},
		{name: "https empty port case fold", scheme: "https", authority: "EXAMPLE.com:", want: "example.com"},
		{name: "ipv6 https empty port", scheme: "https", authority: "[2001:db8::1]:", want: "[2001:db8::1]"},
		{name: "http empty port kept distinct from non-default", scheme: "http", authority: "example.com:8080", want: "example.com:8080"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := canonicalAuthority(tc.scheme, tc.authority); got != tc.want {
				t.Fatalf("canonicalAuthority(%q, %q) = %q, want %q", tc.scheme, tc.authority, got, tc.want)
			}
		})
	}
}

func TestAuthorityFallsBackToURLHost(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("https://example.com:8443/path")
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{
		Method: "GET",
		URL:    u,
		Header: http.Header{},
		// Host intentionally empty; Go clients still send URL.Host on the wire.
	}
	if req.Host != "" {
		t.Fatalf("precondition: Host = %q, want empty", req.Host)
	}
	msg, err := parseRequest(req, false, 0, "https")
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.derived["@authority"]; got != "example.com:8443" {
		t.Fatalf("@authority = %q, want example.com:8443", got)
	}
}

func TestMessageAuthorityFallsBackToURLHost(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("https://EXAMPLE.com/path")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := NewMessage(NewMessageConfig().
		WithMethod("GET").
		WithURL(u).
		WithHeaders(http.Header{}).
		WithScheme("https"))
	// No WithAuthority — URL.Host should supply @authority.
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseMessage(msg, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.derived["@authority"]; got != "example.com" {
		t.Fatalf("@authority = %q, want example.com", got)
	}
}

func TestWithRequestUsesURLHostWhenHostEmpty(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("http://example.com:80/x")
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: "GET", URL: u, Header: http.Header{}}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseMessage(msg, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Default http port omitted after canonicalization.
	if got := parsed.derived["@authority"]; got != "example.com" {
		t.Fatalf("@authority = %q, want example.com", got)
	}
}
