package httpsign

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// MessageDetails aggregates the details of a signed message, for a given signature
type MessageDetails struct {
	Label        string  // Signature dictionary member name (the label in Signature / Signature-Input)
	KeyID        *string // nil when keyid parameter is absent (RFC 9421 does not require it)
	Alg          string
	Fields       Fields
	Created      *time.Time
	Expires      *time.Time
	Nonce        *string
	Tag          *string
	CustomParams map[string]interface{} // non-standard parameters; values are int64, string, bool, or []byte. Nil if none present.
	// Note: when populated via RequestDetails/ResponseDetails (or *ByTag), the message has not been
	// cryptographically verified — treat CustomParams (and all other fields) as untrusted until verified.
}

// Message represents a parsed HTTP message ready for signature verification
// via [Message.Verify]. Prefer building it with [MessageConfig.WithRequest] or
// [MessageConfig.WithResponse]; use the individual With* setters only when you
// do not have an *http.Request / *http.Response (for example, when assembling
// a message from a serverless event).
type Message struct {
	headers  http.Header
	trailers http.Header
	body     *io.ReadCloser

	method     string
	url        *url.URL
	authority  string
	scheme     string
	statusCode *int
	assocReq   *Message
}

// NewMessage constructs a new Message from the provided config.
// For a request message, the config must include a method and headers (and
// normally URL, authority, and scheme for derived components). For a response,
// it must include a status code and headers. Request and response fields must
// not be mixed on the same config.
func NewMessage(config *MessageConfig) (*Message, error) {
	if config == nil {
		config = NewMessageConfig()
	}

	hasRequest := config.method != ""
	hasResponse := config.statusCode != nil

	if !hasRequest && !hasResponse {
		return nil, fmt.Errorf("message config must have either method (for request) or status code (for response)")
	}

	if hasRequest && hasResponse {
		return nil, fmt.Errorf("message config cannot have both request and response fields set")
	}

	if hasRequest {
		if config.headers == nil {
			return nil, fmt.Errorf("request message must have headers")
		}
	}

	if hasResponse {
		if config.headers == nil {
			return nil, fmt.Errorf("response message must have headers")
		}
	}

	var assocReq *Message
	if config.assocReq != nil {
		method := config.assocReq.method
		u := config.assocReq.url
		headers := config.assocReq.headers
		authority := config.assocReq.authority
		scheme := config.assocReq.scheme
		if method == "" || u == nil || headers == nil || authority == "" || scheme == "" {
			return nil, fmt.Errorf("invalid associated request")
		}
		assocReq = &Message{
			method:    method,
			url:       u,
			headers:   headers,
			authority: authority,
			scheme:    scheme,
		}
	}

	return &Message{
		headers:    config.headers,
		trailers:   config.trailers,
		body:       config.body,
		method:     config.method,
		url:        config.url,
		authority:  config.authority,
		scheme:     config.scheme,
		statusCode: config.statusCode,
		assocReq:   assocReq,
	}, nil
}

// MessageConfig builds a [Message] for verification. Prefer [MessageConfig.WithRequest]
// or [MessageConfig.WithResponse]. The other With* methods assemble the same fields
// when you only have constituent parts (method, URL, headers, and so on).
//
// A request Message needs method and headers; include URL, authority, and scheme
// when verifying signatures that cover derived components such as @path or @authority.
// A response Message needs status code and headers; pass the associated request to
// WithResponse (or WithAssociatedRequest) when the signature uses ;req components.
type MessageConfig struct {
	method    string
	url       *url.URL
	headers   http.Header
	trailers  http.Header
	body      *io.ReadCloser
	authority string
	scheme    string

	statusCode *int

	assocReq *MessageConfig
}

// NewMessageConfig returns an empty MessageConfig.
func NewMessageConfig() *MessageConfig {
	return &MessageConfig{}
}

// WithMethod sets the HTTP method for a request Message (@method).
func (b *MessageConfig) WithMethod(method string) *MessageConfig {
	b.method = method
	return b
}

// WithURL sets the request URL used for derived components (@path, @query, and related).
func (b *MessageConfig) WithURL(u *url.URL) *MessageConfig {
	b.url = u
	return b
}

// WithHeaders sets the HTTP header map. Required for both request and response messages.
func (b *MessageConfig) WithHeaders(headers http.Header) *MessageConfig {
	b.headers = headers
	return b
}

// WithTrailers sets trailer fields when the signature covers trailers (;tr).
func (b *MessageConfig) WithTrailers(trailers http.Header) *MessageConfig {
	b.trailers = trailers
	return b
}

// WithBody sets the message body (for Content-Digest validation when applicable).
func (b *MessageConfig) WithBody(body *io.ReadCloser) *MessageConfig {
	b.body = body
	return b
}

// WithAuthority sets the authority for @authority (typically req.Host).
// For client-built requests where Host is empty, pass req.URL.Host instead.
func (b *MessageConfig) WithAuthority(authority string) *MessageConfig {
	b.authority = authority
	return b
}

// WithScheme sets the scheme for @scheme ("http" or "https").
// WithRequest derives this from req.TLS; set it explicitly for hand-built messages
// or when verifying behind a TLS-terminating proxy.
func (b *MessageConfig) WithScheme(scheme string) *MessageConfig {
	b.scheme = scheme
	return b
}

// WithStatusCode sets the response status for @status. Marks the Message as a response.
func (b *MessageConfig) WithStatusCode(statusCode int) *MessageConfig {
	b.statusCode = &statusCode
	return b
}

// WithAssociatedRequest attaches the originating request for ;req components on a
// response signature. Prefer WithResponse(res, req), which calls this for you.
// All of method, URL, headers, authority, and scheme are required on the associated request.
func (b *MessageConfig) WithAssociatedRequest(method string, u *url.URL, headers http.Header, authority, scheme string) *MessageConfig {
	b.assocReq = &MessageConfig{
		method:    method,
		url:       u,
		headers:   headers,
		authority: authority,
		scheme:    scheme,
	}
	return b
}

// WithRequest fills the config from an *http.Request (the usual path for request verification).
// It sets method, URL, headers, trailers, body, authority (req.Host), and scheme from TLS.
func (b *MessageConfig) WithRequest(req *http.Request) *MessageConfig {
	if req == nil {
		return b
	}

	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}

	return b.
		WithMethod(req.Method).
		WithURL(req.URL).
		WithHeaders(req.Header).
		WithTrailers(req.Trailer).
		WithBody(&req.Body).
		WithAuthority(req.Host).
		WithScheme(scheme)
}

// WithResponse fills the config from an *http.Response. When req is non-nil, it also
// records the associated request for signatures that use ;req (Section 2.4).
//
// If WithScheme was called before WithResponse, that value is used for the associated
// request's @scheme (for example X-Forwarded-Proto behind a reverse proxy).
// Otherwise the associated request scheme is derived from req.TLS.
func (b *MessageConfig) WithResponse(res *http.Response, req *http.Request) *MessageConfig {
	if res == nil {
		return b
	}

	b = b.
		WithStatusCode(res.StatusCode).
		WithHeaders(res.Header).
		WithTrailers(res.Trailer).
		WithBody(&res.Body)

	if req != nil {
		scheme := "http"
		if req.TLS != nil {
			scheme = "https"
		}
		if b.scheme != "" {
			scheme = b.scheme
		}
		b = b.WithAssociatedRequest(req.Method, req.URL, req.Header, req.Host, scheme)
	}

	return b
}

// Verify verifies signatureName on this message and returns metadata from Signature-Input.
func (m *Message) Verify(signatureName string, verifier Verifier) (*MessageDetails, error) {
	_, psiSig, err := verifyDebug(signatureName, verifier, m)
	if err != nil {
		return nil, err
	}
	return signatureDetails(signatureName, psiSig)
}
