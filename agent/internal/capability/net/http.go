// Package net implements the ADR-0010 network capabilities. This file owns
// net_http (design §6.7); net_tcp lives in tcp.go and is a separate grant.
//
// net_http is deny-by-default and SSRF-hardened: exact host/port/scheme/method
// allowlists, mandatory TLS verification, no redirects by default, per-hop
// re-checks with cross-origin credential stripping, private/link-local/
// metadata address blocking, verified DNS resolution with a pinned dial
// address, disabled environment proxies, and request/response byte caps.
package net

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	nethttp "net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// httpMaxRedirects caps a followed redirect chain.
const httpMaxRedirects = 10

// HTTPResolver resolves a hostname for net_http. net.DefaultResolver is the
// production implementation; tests inject deterministic answers.
type HTTPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]stdnet.IPAddr, error)
}

// HTTPDialer opens the pinned TCP connection. The handler always dials the
// resolved IP, never the hostname.
type HTTPDialer interface {
	DialContext(ctx context.Context, network, address string) (stdnet.Conn, error)
}

// HTTPHandler implements capability.HTTPHandler.
type HTTPHandler struct {
	// Resolver is injectable for tests; nil uses net.DefaultResolver.
	Resolver HTTPResolver
	// Dialer is injectable for tests; nil uses a net.Dialer.
	Dialer HTTPDialer
	// RootCAs overrides the system trust store for TLS verification. It never
	// disables verification: InsecureSkipVerify is not used anywhere.
	RootCAs *x509.CertPool
}

// NewHTTPHandler builds the env.http_request handler.
func NewHTTPHandler() *HTTPHandler {
	return &HTTPHandler{
		Resolver: stdnet.DefaultResolver,
		Dialer:   &stdnet.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}
}

// RegisterHTTP installs the default net_http handler for brokers that do not
// set BrokerOptions.HTTPHandler. Task 8 calls it during Agent startup.
func RegisterHTTP() { capability.RegisterHTTPHandler(NewHTTPHandler()) }

// httpTarget is one validated request hop.
type httpTarget struct {
	URL    *url.URL
	Host   string // hostname or IP literal from the URL
	Port   int    // effective port
	Method string
	Allow  capability.HTTPAllow
}

// Do performs one policy-checked HTTP request. Redirects are followed manually
// so every hop is re-resolved, re-checked against the allowlist, and dialed to
// its own pinned address.
func (h *HTTPHandler) Do(ctx context.Context, policy capability.HTTPPolicy, req capability.HTTPRequest) (capability.HTTPResponse, error) {
	timeout := policy.TimeoutDuration()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, err := httpDecodeBody(req.BodyBase64, httpRequestCap(policy))
	if err != nil {
		return capability.HTTPResponse{}, err
	}
	headers, err := httpValidateHeaders(req.Headers)
	if err != nil {
		return capability.HTTPResponse{}, err
	}
	parsed, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return capability.HTTPResponse{}, fmt.Errorf("%w: invalid URL: %v", capability.ErrInvalid, err)
	}

	currentURL := parsed
	currentMethod := strings.ToUpper(strings.TrimSpace(req.Method))
	currentBody := body
	currentHeaders := headers
	maxResponse := httpResponseCap(policy)

	for hop := 0; ; hop++ {
		target, err := httpCheckTarget(policy, currentMethod, currentURL)
		if err != nil {
			return capability.HTTPResponse{}, err
		}
		ips, err := h.httpResolve(ctx, target)
		if err != nil {
			return capability.HTTPResponse{}, err
		}
		transport := h.httpTransport(target, ips, timeout)
		client := &nethttp.Client{
			Transport: transport,
			// Redirects are handled below; the client must never follow one
			// without the per-hop policy checks.
			CheckRedirect: func(*nethttp.Request, []*nethttp.Request) error {
				return nethttp.ErrUseLastResponse
			},
		}
		httpReq, err := httpBuildRequest(ctx, target, currentBody, currentHeaders)
		if err != nil {
			transport.CloseIdleConnections()
			return capability.HTTPResponse{}, err
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			transport.CloseIdleConnections()
			return capability.HTTPResponse{}, httpClassifyError(err)
		}

		location := ""
		if policy.FollowRedirects && httpIsRedirect(resp.StatusCode) {
			location = resp.Header.Get("Location")
		}
		if location == "" {
			out, readErr := httpReadResponse(resp, maxResponse)
			_ = resp.Body.Close()
			transport.CloseIdleConnections()
			return out, readErr
		}
		if hop >= httpMaxRedirects {
			_ = resp.Body.Close()
			transport.CloseIdleConnections()
			return capability.HTTPResponse{}, fmt.Errorf("%w: redirect limit %d exceeded", capability.ErrLimit, httpMaxRedirects)
		}
		nextURL, err := currentURL.Parse(location)
		if err != nil {
			_ = resp.Body.Close()
			transport.CloseIdleConnections()
			return capability.HTTPResponse{}, fmt.Errorf("%w: invalid redirect location %q", capability.ErrInvalid, location)
		}
		if !httpSameOrigin(currentURL, nextURL) {
			// Cross-origin redirect: never forward guest credentials.
			for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Cookie2"} {
				delete(currentHeaders, nethttp.CanonicalHeaderKey(name))
			}
		}
		currentMethod = httpRedirectMethod(resp.StatusCode, currentMethod)
		if currentMethod == nethttp.MethodGet || currentMethod == nethttp.MethodHead {
			currentBody = nil
		}
		// Drain a bounded amount so the connection can be reused/closed
		// cleanly, then move to the next hop.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		transport.CloseIdleConnections()
		currentURL = nextURL
	}
}

// httpCheckTarget validates one hop against the exact allowlist.
func httpCheckTarget(policy capability.HTTPPolicy, method string, u *url.URL) (*httpTarget, error) {
	if u == nil {
		return nil, fmt.Errorf("%w: nil URL", capability.ErrInvalid)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if !httpValidMethod(method) {
		return nil, fmt.Errorf("%w: invalid method %q", capability.ErrInvalid, method)
	}
	if method == nethttp.MethodConnect || method == nethttp.MethodTrace {
		return nil, fmt.Errorf("%w: method %s is not allowed", capability.ErrDenied, method)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", capability.ErrDenied, u.Scheme)
	}
	// Normalize so net/http and TLS handling see a canonical scheme.
	u.Scheme = scheme
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL userinfo is not allowed", capability.ErrDenied)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque URL is not allowed", capability.ErrInvalid)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: URL host required", capability.ErrInvalid)
	}
	port, err := httpEffectivePort(u, scheme)
	if err != nil {
		return nil, err
	}
	allow, ok := httpMatchAllow(policy, scheme, host, port, method)
	if !ok {
		return nil, fmt.Errorf("%w: %s %s://%s:%d is not allowlisted", capability.ErrDenied, method, scheme, host, port)
	}
	return &httpTarget{URL: u, Host: host, Port: port, Method: method, Allow: allow}, nil
}

func httpEffectivePort(u *url.URL, scheme string) (int, error) {
	if raw := u.Port(); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return 0, fmt.Errorf("%w: invalid port %q", capability.ErrInvalid, raw)
		}
		return port, nil
	}
	if scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

// httpMatchAllow requires an exact host, port, scheme, and method match. There
// are no wildcards.
func httpMatchAllow(policy capability.HTTPPolicy, scheme, host string, port int, method string) (capability.HTTPAllow, bool) {
	for _, entry := range policy.Allow {
		if !httpHostEqual(entry.Host, host) {
			continue
		}
		if !httpIntIn(entry.Ports, port) {
			continue
		}
		if !httpStringInFold(entry.Schemes, scheme) {
			continue
		}
		if !httpStringInFold(entry.Methods, method) {
			continue
		}
		return entry, true
	}
	return capability.HTTPAllow{}, false
}

// httpResolve validates DNS resolution and returns the addresses to pin. A
// hostname that resolves to any private, link-local, metadata, or otherwise
// blocked address fails closed. An allowlisted IP literal is explicitly
// allowed, including loopback and private ranges (lab and device use cases).
func (h *HTTPHandler) httpResolve(ctx context.Context, target *httpTarget) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(target.Host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	resolver := h.Resolver
	if resolver == nil {
		resolver = stdnet.DefaultResolver
	}
	addrs, err := resolver.LookupIPAddr(ctx, target.Host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %q: %v", capability.ErrUnavailable, target.Host, err)
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, entry := range addrs {
		ip, ok := netip.AddrFromSlice(entry.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if httpBlockedAddr(ip) {
			return nil, fmt.Errorf("%w: %s resolves to blocked address %s (SSRF guard)", capability.ErrDenied, target.Host, ip)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: resolve %q: no usable addresses", capability.ErrUnavailable, target.Host)
	}
	return out, nil
}

// httpPinnedDialer dials only the pre-resolved addresses. The hostname is
// never re-resolved at dial time, which defeats DNS rebinding.
func (h *HTTPHandler) httpPinnedDialer(port int, ips []netip.Addr) func(ctx context.Context, network, address string) (stdnet.Conn, error) {
	dialer := h.Dialer
	if dialer == nil {
		dialer = &stdnet.Dialer{Timeout: 10 * time.Second}
	}
	portText := strconv.Itoa(port)
	return func(ctx context.Context, network, _ string) (stdnet.Conn, error) {
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, stdnet.JoinHostPort(ip.String(), portText))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("no resolved addresses")
		}
		return nil, lastErr
	}
}

func (h *HTTPHandler) httpTransport(target *httpTarget, ips []netip.Addr, timeout time.Duration) *nethttp.Transport {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    h.RootCAs,
	}
	if target.URL.Scheme == "https" {
		// The pinned dial address is an IP; verification must still use the
		// URL hostname (or the literal IP when the URL is an IP).
		tlsConfig.ServerName = target.Host
	}
	return &nethttp.Transport{
		// nil means no proxy: HTTP_PROXY/HTTPS_PROXY are deliberately ignored.
		Proxy:                 nil,
		DialContext:           h.httpPinnedDialer(target.Port, ips),
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		DisableKeepAlives:     true,
	}
}

func httpBuildRequest(ctx context.Context, target *httpTarget, body []byte, headers map[string]string) (*nethttp.Request, error) {
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := nethttp.NewRequestWithContext(ctx, target.Method, target.URL.String(), reader)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", capability.ErrInvalid, err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}
	return req, nil
}

func httpReadResponse(resp *nethttp.Response, maxBytes int) (capability.HTTPResponse, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return capability.HTTPResponse{}, fmt.Errorf("%w: read response: %v", capability.ErrIO, err)
	}
	if len(data) > maxBytes {
		return capability.HTTPResponse{}, fmt.Errorf("%w: response exceeds %d bytes", capability.ErrLimit, maxBytes)
	}
	return capability.HTTPResponse{
		Status:     resp.StatusCode,
		Headers:    httpResponseHeaders(resp.Header),
		BodyBase64: base64.StdEncoding.EncodeToString(data),
	}, nil
}

func httpResponseHeaders(header nethttp.Header) map[string]string {
	if len(header) == 0 {
		return nil
	}
	out := make(map[string]string, len(header))
	for name, values := range header {
		out[name] = strings.Join(values, ", ")
	}
	return out
}

func httpDecodeBody(encoded string, maxBytes int) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = capability.DefaultHTTPMaxRequest
	}
	// Reject oversized bodies before allocating the decoded form.
	if len(encoded) > ((maxBytes+2)/3)*4+4 {
		return nil, fmt.Errorf("%w: request body exceeds %d bytes", capability.ErrLimit, maxBytes)
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: bodyBase64: %v", capability.ErrInvalid, err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: request body %d exceeds %d bytes", capability.ErrLimit, len(data), maxBytes)
	}
	return data, nil
}

func httpValidateHeaders(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		if !httpValidToken(name) {
			return nil, fmt.Errorf("%w: invalid header name %q", capability.ErrInvalid, name)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%w: header %q contains a control character", capability.ErrInvalid, name)
		}
		canonical := nethttp.CanonicalHeaderKey(name)
		switch strings.ToLower(canonical) {
		case "host", "content-length", "transfer-encoding", "connection",
			"proxy-connection", "upgrade", "trailer", "te":
			return nil, fmt.Errorf("%w: header %q cannot be set by the guest", capability.ErrDenied, name)
		}
		out[canonical] = value
	}
	return out, nil
}

func httpRequestCap(policy capability.HTTPPolicy) int {
	if policy.MaxRequestBytes > 0 {
		return policy.MaxRequestBytes
	}
	return capability.DefaultHTTPMaxRequest
}

func httpResponseCap(policy capability.HTTPPolicy) int {
	if policy.MaxResponseBytes > 0 {
		return policy.MaxResponseBytes
	}
	return capability.DefaultHTTPMaxResponse
}

func httpIsRedirect(status int) bool {
	switch status {
	case nethttp.StatusMovedPermanently, nethttp.StatusFound, nethttp.StatusSeeOther,
		nethttp.StatusTemporaryRedirect, nethttp.StatusPermanentRedirect:
		return true
	}
	return false
}

// httpRedirectMethod mirrors net/http: 301/302/303 turn non-GET/HEAD methods
// into GET; 307/308 preserve method and body.
func httpRedirectMethod(status int, method string) string {
	switch status {
	case nethttp.StatusMovedPermanently, nethttp.StatusFound, nethttp.StatusSeeOther:
		if method != nethttp.MethodGet && method != nethttp.MethodHead {
			return nethttp.MethodGet
		}
	}
	return method
}

func httpSameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		httpHostEqual(a.Hostname(), b.Hostname()) &&
		httpURLPort(a) == httpURLPort(b)
}

func httpURLPort(u *url.URL) int {
	if raw := u.Port(); raw != "" {
		if port, err := strconv.Atoi(raw); err == nil {
			return port
		}
		return -1
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	return 80
}

// httpHostEqual compares hosts case-insensitively and canonicalizes IP
// literals (including IPv4-mapped IPv6).
func httpHostEqual(a, b string) bool {
	if ipA, err := netip.ParseAddr(a); err == nil {
		ipB, err := netip.ParseAddr(b)
		return err == nil && ipA.Unmap() == ipB.Unmap()
	}
	return strings.EqualFold(a, b)
}

func httpIntIn(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func httpStringInFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), want) {
			return true
		}
	}
	return false
}

func httpValidMethod(method string) bool {
	return method != "" && httpValidToken(method)
}

func httpValidToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !httpTokenChar(value[i]) {
			return false
		}
	}
	return true
}

func httpTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// httpBlockedPrefixes are the address ranges that SSRF must never reach unless
// the operator allowlists the literal IP. Metadata endpoints (169.254.169.254)
// fall under link-local.
var httpBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func httpBlockedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, prefix := range httpBlockedPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func httpClassifyError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, capability.ErrInvalid),
		errors.Is(err, capability.ErrDenied),
		errors.Is(err, capability.ErrLimit),
		errors.Is(err, capability.ErrUnavailable):
		return err
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return fmt.Errorf("%w: request timeout: %v", capability.ErrLimit, err)
	default:
		return fmt.Errorf("%w: %v", capability.ErrUnavailable, err)
	}
}
