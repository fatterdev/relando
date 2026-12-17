package net

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	stdnet "net"
	nethttp "net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

func httpTestAllow(host string, ports []int, scheme string, methods ...string) capability.HTTPAllow {
	return capability.HTTPAllow{Host: host, Ports: ports, Schemes: []string{scheme}, Methods: methods}
}

func httpTestPolicy(allow ...capability.HTTPAllow) capability.HTTPPolicy {
	return capability.HTTPPolicy{
		Allow:            allow,
		MaxRequestBytes:  1 << 20,
		MaxResponseBytes: 1 << 20,
		Timeout:          "5s",
	}
}

func httpTestServerPort(t *testing.T, rawURL string) int {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatalf("port of %q: %v", rawURL, err)
	}
	return port
}

func httpTestBody(t *testing.T, resp capability.HTTPResponse) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return string(raw)
}

type httpTestStaticResolver struct {
	ips []stdnet.IPAddr
	err error
}

func (r httpTestStaticResolver) LookupIPAddr(context.Context, string) ([]stdnet.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.ips, nil
}

type httpTestFailDialer struct{ t *testing.T }

func (d httpTestFailDialer) DialContext(context.Context, string, string) (stdnet.Conn, error) {
	d.t.Helper()
	d.t.Fatal("dial must not be attempted")
	return nil, errors.New("unreachable")
}

type httpTestRecordingDialer struct {
	mu        sync.Mutex
	real      string
	addresses []string
}

func (d *httpTestRecordingDialer) DialContext(ctx context.Context, network, address string) (stdnet.Conn, error) {
	d.mu.Lock()
	d.addresses = append(d.addresses, address)
	d.mu.Unlock()
	var dialer stdnet.Dialer
	return dialer.DialContext(ctx, "tcp", d.real)
}

func (d *httpTestRecordingDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addresses...)
}

func TestHTTPGetAllowed(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.Method != nethttp.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(nethttp.StatusCreated)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method: "GET",
		URL:    srv.URL + "/x",
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != nethttp.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.Status)
	}
	if body := httpTestBody(t, resp); body != "hello" {
		t.Fatalf("body = %q", body)
	}
	if resp.Headers["X-Test"] != "yes" {
		t.Fatalf("headers = %v", resp.Headers)
	}

	// Scheme and method are normalized before validation and transport.
	resp, err = NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method: "get",
		URL:    "HTTP://127.0.0.1:" + strconv.Itoa(httpTestServerPort(t, srv.URL)) + "/x",
	})
	if err != nil {
		t.Fatalf("uppercase scheme: %v", err)
	}
	if resp.Status != nethttp.StatusCreated {
		t.Fatalf("uppercase scheme status = %d", resp.Status)
	}
}

func TestHTTPPostBodyAndHeaders(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		_, _ = w.Write([]byte(string(body) + "|" + r.Header.Get("X-Guest")))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "POST"))
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method:     "POST",
		URL:        srv.URL,
		Headers:    map[string]string{"X-Guest": "1", "Content-Type": "text/plain"},
		BodyBase64: base64.StdEncoding.EncodeToString([]byte("payload")),
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if body := httpTestBody(t, resp); body != "payload|1" {
		t.Fatalf("body = %q", body)
	}
}

func TestHTTPAllowlistMatrix(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := httpTestServerPort(t, srv.URL)
	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{port}, "http", "GET"))

	cases := []struct {
		name string
		req  capability.HTTPRequest
	}{
		{"host", capability.HTTPRequest{Method: "GET", URL: "http://example.com/"}},
		{"port", capability.HTTPRequest{Method: "GET", URL: "http://127.0.0.1:" + strconv.Itoa(port+1) + "/"}},
		{"scheme", capability.HTTPRequest{Method: "GET", URL: "https://127.0.0.1:" + strconv.Itoa(port) + "/"}},
		{"method", capability.HTTPRequest{Method: "POST", URL: srv.URL}},
		{"userinfo", capability.HTTPRequest{Method: "GET", URL: "http://user:pass@127.0.0.1:" + strconv.Itoa(port) + "/"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHTTPHandler().Do(context.Background(), policy, tc.req)
			if !errors.Is(err, capability.ErrDenied) {
				t.Fatalf("err = %v, want ErrDenied", err)
			}
		})
	}
}

func TestHTTPBlocksPrivateAndMetadataAddresses(t *testing.T) {
	policy := httpTestPolicy(httpTestAllow("allowed.test", []int{80}, "http", "GET"))
	blocked := []string{
		"10.0.0.7", "172.16.5.4", "192.168.1.9", "127.0.0.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "fc00::1", "fe80::1", "ff02::1", "::ffff:10.0.0.7",
	}
	for _, raw := range blocked {
		t.Run(raw, func(t *testing.T) {
			ip := stdnet.ParseIP(raw)
			if ip == nil {
				t.Fatalf("bad test IP %q", raw)
			}
			h := &HTTPHandler{
				Resolver: httpTestStaticResolver{ips: []stdnet.IPAddr{{IP: ip}}},
				Dialer:   httpTestFailDialer{t: t},
			}
			_, err := h.Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: "http://allowed.test/"})
			if !errors.Is(err, capability.ErrDenied) {
				t.Fatalf("err = %v, want ErrDenied", err)
			}
		})
	}

	// A mixed answer fails closed even when one address is public.
	h := &HTTPHandler{
		Resolver: httpTestStaticResolver{ips: []stdnet.IPAddr{
			{IP: stdnet.ParseIP("93.184.216.34")},
			{IP: stdnet.ParseIP("10.0.0.7")},
		}},
		Dialer: httpTestFailDialer{t: t},
	}
	if _, err := h.Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: "http://allowed.test/"}); !errors.Is(err, capability.ErrDenied) {
		t.Fatalf("mixed resolution: err = %v, want ErrDenied", err)
	}
}

func TestHTTPBlockedAddrClassification(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.31.255.255", "192.168.0.1", "224.0.0.1", "240.0.0.1",
		"::", "::1", "fc00::1", "fe80::1", "ff02::1", "::ffff:192.168.1.1",
	}
	for _, raw := range blocked {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("bad test IP %q: %v", raw, err)
		}
		if !httpBlockedAddr(addr) {
			t.Fatalf("%s should be blocked", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatal(err)
		}
		if httpBlockedAddr(addr) {
			t.Fatalf("%s should be allowed", raw)
		}
	}
}

func TestHTTPDNSResolutionPinned(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte("pinned"))
	}))
	defer srv.Close()
	port := httpTestServerPort(t, srv.URL)

	dialer := &httpTestRecordingDialer{real: srv.Listener.Addr().String()}
	h := &HTTPHandler{
		Resolver: httpTestStaticResolver{ips: []stdnet.IPAddr{{IP: stdnet.ParseIP("93.184.216.34")}}},
		Dialer:   dialer,
	}
	policy := httpTestPolicy(httpTestAllow("allowed.test", []int{port}, "http", "GET"))
	resp, err := h.Do(context.Background(), policy, capability.HTTPRequest{
		Method: "GET",
		URL:    "http://allowed.test:" + strconv.Itoa(port) + "/",
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if body := httpTestBody(t, resp); body != "pinned" {
		t.Fatalf("body = %q", body)
	}
	want := "93.184.216.34:" + strconv.Itoa(port)
	if got := dialer.dialed(); len(got) != 1 || got[0] != want {
		t.Fatalf("dialed %v, want [%s]", got, want)
	}
}

func TestHTTPRedirectNotFollowedByDefault(t *testing.T) {
	var finalHits int32
	mux := nethttp.NewServeMux()
	mux.HandleFunc("/start", func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, "/final", nethttp.StatusFound)
	})
	mux.HandleFunc("/final", func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		atomic.AddInt32(&finalHits, 1)
		_, _ = w.Write([]byte("final"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL + "/start"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != nethttp.StatusFound {
		t.Fatalf("status = %d, want 302", resp.Status)
	}
	if got := atomic.LoadInt32(&finalHits); got != 0 {
		t.Fatalf("redirect was followed (%d final hits)", got)
	}
}

func TestHTTPRedirectFollowSameOriginKeepsAuthorization(t *testing.T) {
	authCh := make(chan string, 1)
	mux := nethttp.NewServeMux()
	mux.HandleFunc("/start", func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, "/final", nethttp.StatusFound)
	})
	mux.HandleFunc("/final", func(w nethttp.ResponseWriter, r *nethttp.Request) {
		authCh <- r.Header.Get("Authorization")
		_, _ = w.Write([]byte("final"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	policy.FollowRedirects = true
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method:  "GET",
		URL:     srv.URL + "/start",
		Headers: map[string]string{"Authorization": "Bearer token"},
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != nethttp.StatusOK || httpTestBody(t, resp) != "final" {
		t.Fatalf("status = %d body = %q", resp.Status, httpTestBody(t, resp))
	}
	select {
	case got := <-authCh:
		if got != "Bearer token" {
			t.Fatalf("same-origin Authorization = %q", got)
		}
	default:
		t.Fatal("final handler did not run")
	}
}

func TestHTTPRedirectCrossOriginStripsAuthorization(t *testing.T) {
	authCh := make(chan string, 1)
	target := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		authCh <- r.Header.Get("Authorization")
		_, _ = w.Write([]byte("final"))
	}))
	defer target.Close()
	origin := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, target.URL+"/final", nethttp.StatusFound)
	}))
	defer origin.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{
		httpTestServerPort(t, origin.URL),
		httpTestServerPort(t, target.URL),
	}, "http", "GET"))
	policy.FollowRedirects = true
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method:  "GET",
		URL:     origin.URL + "/start",
		Headers: map[string]string{"Authorization": "Bearer secret"},
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != nethttp.StatusOK {
		t.Fatalf("status = %d", resp.Status)
	}
	select {
	case got := <-authCh:
		if got != "" {
			t.Fatalf("cross-origin Authorization leaked: %q", got)
		}
	default:
		t.Fatal("cross-origin target did not run")
	}
}

func TestHTTPRedirectToDisallowedHost(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, "http://evil.invalid/final", nethttp.StatusFound)
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	policy.FollowRedirects = true
	_, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL})
	if !errors.Is(err, capability.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
}

func TestHTTPRedirectRechecksMethod(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, "/final", nethttp.StatusSeeOther)
	}))
	defer srv.Close()

	// Only POST is allowlisted; the 303 turns the next hop into GET, which must
	// be re-checked and denied.
	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "POST"))
	policy.FollowRedirects = true
	_, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "POST", URL: srv.URL})
	if !errors.Is(err, capability.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
}

func TestHTTPResponseByteCap(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 64)))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	policy.MaxResponseBytes = 8
	_, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
}

func TestHTTPRequestByteCap(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "POST"))
	policy.MaxRequestBytes = 8
	_, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{
		Method:     "POST",
		URL:        srv.URL,
		BodyBase64: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 64))),
	})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("oversized request reached the server (%d hits)", got)
	}
}

func TestHTTPProxyDisabled(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte("direct"))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	resp, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if body := httpTestBody(t, resp); body != "direct" {
		t.Fatalf("body = %q", body)
	}
}

func TestHTTPTLSVerificationMandatory(t *testing.T) {
	srv := httptest.NewTLSServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer srv.Close()
	port := httpTestServerPort(t, srv.URL)
	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{port}, "https", "GET"))

	if _, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL}); err == nil {
		t.Fatal("expected TLS verification failure without a trusted root")
	}

	trusted := NewHTTPHandler()
	trusted.RootCAs = srv.Client().Transport.(*nethttp.Transport).TLSClientConfig.RootCAs
	resp, err := trusted.Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL})
	if err != nil {
		t.Fatalf("trusted TLS request: %v", err)
	}
	if body := httpTestBody(t, resp); body != "secure" {
		t.Fatalf("body = %q", body)
	}
}

func TestHTTPTimeout(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte("late"))
	}))
	defer srv.Close()

	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{httpTestServerPort(t, srv.URL)}, "http", "GET"))
	policy.Timeout = "20ms"
	start := time.Now()
	_, err := NewHTTPHandler().Do(context.Background(), policy, capability.HTTPRequest{Method: "GET", URL: srv.URL})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced: elapsed %s", elapsed)
	}
}

func TestHTTPRejectsUnsafeHeadersAndURLs(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := httpTestServerPort(t, srv.URL)
	policy := httpTestPolicy(httpTestAllow("127.0.0.1", []int{port}, "http", "GET"))

	cases := []struct {
		name string
		req  capability.HTTPRequest
		want error
	}{
		{"host header", capability.HTTPRequest{Method: "GET", URL: srv.URL, Headers: map[string]string{"Host": "evil.test"}}, capability.ErrDenied},
		{"invalid header", capability.HTTPRequest{Method: "GET", URL: srv.URL, Headers: map[string]string{"Bad Header": "x"}}, capability.ErrInvalid},
		{"crlf header", capability.HTTPRequest{Method: "GET", URL: srv.URL, Headers: map[string]string{"X-Test": "a\r\nb"}}, capability.ErrInvalid},
		{"bad base64", capability.HTTPRequest{Method: "GET", URL: srv.URL, BodyBase64: "!!!"}, capability.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHTTPHandler().Do(context.Background(), policy, tc.req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestHTTPRegister(t *testing.T) {
	RegisterHTTP()
	t.Cleanup(func() { capability.RegisterHTTPHandler(nil) })
}
