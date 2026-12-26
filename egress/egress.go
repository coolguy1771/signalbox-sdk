// Package egress builds HTTP clients that can reach one provider and nothing else.
//
// It follows case 1 of the OWASP SSRF Prevention cheat sheet: the destination is
// known in advance, so requests are held to an allowlist of exactly one origin.
package egress

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// Errors returned, wrapped, by a refused request.
var (
	ErrDestination = errors.New("destination is not the registered provider")
	ErrAddress     = errors.New("destination address is not allowed")
	ErrTooLarge    = errors.New("response is too large")
)

type options struct{ loopback bool }

// Option changes a client.
type Option func(*options)

// AllowLoopback permits plain HTTP and loopback addresses. Use it only in tests
// and local development.
func AllowLoopback() Option { return func(o *options) { o.loopback = true } }

// NewClient returns a client for the origin of base. Requests to another origin,
// redirects, and link-local addresses such as a cloud metadata service all fail.
// Private addresses are allowed, because providers often live on them.
func NewClient(base *url.URL, opts ...Option) (*http.Client, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if base.Scheme != "https" && (!o.loopback || base.Scheme != "http") {
		return nil, fmt.Errorf("provider URL %q must use https", base.Redacted())
	}
	if base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, fmt.Errorf("provider URL %q must be an origin with an optional path", base.Redacted())
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		// This runs after name resolution, so a DNS answer cannot bypass it.
		return checkAddress(address, o.loopback)
	}}
	transport := &http.Transport{
		Proxy:                 nil, // A proxy variable must not move provider credentials.
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   10,
		MaxConnsPerHost:       50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: otelhttp.NewTransport(&pinned{scheme: base.Scheme, host: base.Host, next: transport}),
		// Following a redirect could carry a credential to another path or host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func checkAddress(address string, loopback bool) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrAddress, address)
	}
	ip := ap.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || (ip.IsLoopback() && !loopback) {
		return fmt.Errorf("%w: %s", ErrAddress, ip)
	}
	return nil
}

type pinned struct {
	scheme, host string
	next         http.RoundTripper
}

func (p *pinned) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != p.scheme || r.URL.Host != p.host {
		return nil, fmt.Errorf("%w: %s://%s", ErrDestination, r.URL.Scheme, r.URL.Host)
	}
	return p.next.RoundTrip(r)
}

// ReadLimited reads at most limit bytes and fails if there are more.
func ReadLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}
