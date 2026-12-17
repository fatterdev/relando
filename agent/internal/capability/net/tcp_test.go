package net_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	capnet "github.com/fatterdev/relando/agent/internal/capability/net"
)

// tcpTestServer is a loopback listener that runs a handler per accepted
// connection and closes everything at cleanup.
type tcpTestServer struct {
	ln   stdnet.Listener
	host string
	port int

	mu     sync.Mutex
	closed bool
	conns  []stdnet.Conn
	wg     sync.WaitGroup
}

func tcpStartServer(t *testing.T, handle func(stdnet.Conn)) *tcpTestServer {
	t.Helper()
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr, ok := ln.Addr().(*stdnet.TCPAddr)
	if !ok {
		_ = ln.Close()
		t.Fatalf("unexpected listener address type %T", ln.Addr())
	}
	s := &tcpTestServer{ln: ln, host: addr.IP.String(), port: addr.Port}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = conn.Close()
				return
			}
			s.conns = append(s.conns, conn)
			s.wg.Add(1)
			s.mu.Unlock()
			go func(c stdnet.Conn) {
				defer s.wg.Done()
				defer func() { _ = c.Close() }()
				handle(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		s.mu.Lock()
		s.closed = true
		_ = ln.Close()
		for _, c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func tcpSplitAddr(t *testing.T, addr stdnet.Addr) (string, int) {
	t.Helper()
	tcpAddr, ok := addr.(*stdnet.TCPAddr)
	if !ok {
		t.Fatalf("unexpected address type %T", addr)
	}
	return tcpAddr.IP.String(), tcpAddr.Port
}

func tcpPolicy(allow ...capability.TCPAllow) capability.TCPPolicy {
	return capability.TCPPolicy{
		Allow:    allow,
		MaxConns: 2,
		MaxBytes: 1 << 20,
		Timeout:  "5s",
	}
}

func tcpWriteAll(t *testing.T, conn capability.TCPConn, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for len(data) > 0 {
		n, err := conn.Write(ctx, data)
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		if n <= 0 {
			t.Fatalf("write returned %d bytes", n)
		}
		data = data[n:]
	}
}

func tcpReadExact(t *testing.T, conn capability.TCPConn, size int) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	buf := make([]byte, size)
	got := 0
	for got < size {
		n, err := conn.Read(ctx, buf[got:])
		if err != nil {
			t.Fatalf("read after %d/%d bytes: %v", got, size, err)
		}
		if n == 0 {
			t.Fatalf("read returned 0 bytes at %d/%d", got, size)
		}
		got += n
	}
	return buf
}

func tcpReadUntil(t *testing.T, conn capability.TCPConn, marker string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(ctx, buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if strings.Contains(out.String(), marker) {
			return out.String()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out.String()
			}
			t.Fatalf("read while waiting for %q: %v (got %q)", marker, err, out.String())
		}
	}
}

// tcpCountingDialer proves denied destinations never reach the network.
type tcpCountingDialer struct {
	mu    sync.Mutex
	calls int
}

func (d *tcpCountingDialer) DialContext(context.Context, string, string) (stdnet.Conn, error) {
	d.mu.Lock()
	d.calls++
	d.mu.Unlock()
	return nil, errors.New("unexpected dial")
}

func (d *tcpCountingDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

// tcpBlockingDialer blocks until the dial context ends, making dial-timeout
// behavior deterministic without touching the network.
type tcpBlockingDialer struct{}

func (tcpBlockingDialer) DialContext(ctx context.Context, _, _ string) (stdnet.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestTCPHandlerPlainRoundTrip(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(c, c) // echo
	})

	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	tcpWriteAll(t, conn, []byte("ping"))
	got := tcpReadExact(t, conn, 4)
	if string(got) != "ping" {
		t.Fatalf("echo = %q, want %q", got, "ping")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestTCPHandlerAllowlistDenied(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(io.Discard, c)
	})

	dialer := &tcpCountingDialer{}
	h := capnet.NewTCPHandler(capnet.TCPHandlerOptions{Dialer: dialer})

	cases := []struct {
		name   string
		policy capability.TCPPolicy
		host   string
		port   int
		useTLS bool
	}{
		{
			name:   "default deny empty policy",
			policy: capability.TCPPolicy{},
			host:   srv.host,
			port:   srv.port,
		},
		{
			name:   "wrong host",
			policy: tcpPolicy(capability.TCPAllow{Host: "127.0.0.2", Port: srv.port}),
			host:   srv.host,
			port:   srv.port,
		},
		{
			name:   "wrong port",
			policy: tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port + 1}),
			host:   srv.host,
			port:   srv.port,
		},
		{
			name:   "tls flag mismatch",
			policy: tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port, TLS: true}),
			host:   srv.host,
			port:   srv.port,
		},
		{
			name:   "tls required by guest only",
			policy: tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port}),
			host:   srv.host,
			port:   srv.port,
			useTLS: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.Connect(context.Background(), tc.policy, tc.host, tc.port, tc.useTLS)
			if !errors.Is(err, capability.ErrDenied) {
				t.Fatalf("connect error = %v, want ErrDenied", err)
			}
		})
	}
	if got := dialer.count(); got != 0 {
		t.Fatalf("denied destinations dialed %d times, want 0", got)
	}
}

func TestTCPHandlerRejectsInvalidTargets(t *testing.T) {
	dialer := &tcpCountingDialer{}
	h := capnet.NewTCPHandler(capnet.TCPHandlerOptions{Dialer: dialer})
	policy := tcpPolicy(capability.TCPAllow{Host: "127.0.0.1", Port: 80})

	cases := []struct {
		name string
		host string
		port int
	}{
		{name: "empty host", host: "", port: 80},
		{name: "host with space", host: "bad host", port: 80},
		{name: "host with slash", host: "bad/host", port: 80},
		{name: "bracketed ipv6", host: "[::1]", port: 80},
		{name: "host with port", host: "example.com:80", port: 80},
		{name: "port zero", host: "127.0.0.1", port: 0},
		{name: "port too high", host: "127.0.0.1", port: 65536},
		{name: "port negative", host: "127.0.0.1", port: -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.Connect(context.Background(), policy, tc.host, tc.port, false)
			if !errors.Is(err, capability.ErrInvalid) {
				t.Fatalf("connect error = %v, want ErrInvalid", err)
			}
		})
	}
	if got := dialer.count(); got != 0 {
		t.Fatalf("invalid targets dialed %d times, want 0", got)
	}
}

func TestTCPHandlerTLSVerifiedRoundTrip(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host, port := tcpSplitAddr(t, srv.Listener.Addr())
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	policy := tcpPolicy(capability.TCPAllow{Host: host, Port: port, TLS: true})

	handlers := map[string]*capnet.TCPHandler{
		"root CAs option":   capnet.NewTCPHandler(capnet.TCPHandlerOptions{RootCAs: pool}),
		"tls config option": capnet.NewTCPHandler(capnet.TCPHandlerOptions{TLSConfig: &tls.Config{RootCAs: pool}}),
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			conn, err := h.Connect(context.Background(), policy, host, port, true)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer func() { _ = conn.Close() }()

			request := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
			tcpWriteAll(t, conn, []byte(request))
			response := tcpReadUntil(t, conn, "200 OK")
			if !strings.Contains(response, "200 OK") {
				t.Fatalf("response = %q, want 200 OK", response)
			}
		})
	}
}

func TestTCPHandlerTLSRejectsUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, port := tcpSplitAddr(t, srv.Listener.Addr())
	policy := tcpPolicy(capability.TCPAllow{Host: host, Port: port, TLS: true})

	t.Run("system roots reject self-signed cert", func(t *testing.T) {
		h := capnet.NewTCPHandler()
		if _, err := h.Connect(context.Background(), policy, host, port, true); err == nil {
			t.Fatal("connect succeeded with an untrusted certificate")
		} else if !errors.Is(err, capability.ErrIO) {
			t.Fatalf("connect error = %v, want ErrIO", err)
		}
	})

	t.Run("insecure skip verify injection is neutralized", func(t *testing.T) {
		h := capnet.NewTCPHandler(capnet.TCPHandlerOptions{
			TLSConfig: &tls.Config{InsecureSkipVerify: true},
		})
		if _, err := h.Connect(context.Background(), policy, host, port, true); err == nil {
			t.Fatal("connect succeeded despite mandatory verification")
		} else if !errors.Is(err, capability.ErrIO) {
			t.Fatalf("connect error = %v, want ErrIO", err)
		}
	})
}

func TestTCPHandlerReadTimeout(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(io.Discard, c) // accept but never write
	})
	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})
	policy.Timeout = "120ms"

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	_, err = conn.Read(context.Background(), make([]byte, 16))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("read succeeded, want timeout")
	}
	if !errors.Is(err, capability.ErrIO) || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("read error = %v, want an i/o timeout", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("read took %s, want policy timeout near 120ms", elapsed)
	}
}

func TestTCPHandlerReadCancellation(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(io.Discard, c)
	})
	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})
	policy.Timeout = "10s"

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, readErr := conn.Read(ctx, make([]byte, 16))
		result <- readErr
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read did not observe context cancellation")
	}
}

func TestTCPHandlerDialTimeout(t *testing.T) {
	h := capnet.NewTCPHandler(capnet.TCPHandlerOptions{Dialer: tcpBlockingDialer{}})
	policy := tcpPolicy(capability.TCPAllow{Host: "device.local", Port: 9000})
	policy.Timeout = "80ms"

	start := time.Now()
	_, err := h.Connect(context.Background(), policy, "device.local", 9000, false)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("connect succeeded, want dial timeout")
	}
	if !errors.Is(err, capability.ErrIO) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connect error = %v, want i/o deadline exceeded", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("dial took %s, want policy timeout near 80ms", elapsed)
	}
}

func TestTCPHandlerCloseUnblocksRead(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(io.Discard, c)
	})
	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	result := make(chan error, 1)
	go func() {
		_, readErr := conn.Read(context.Background(), make([]byte, 16))
		result <- readErr
	}()

	time.Sleep(50 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("blocked read succeeded after close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close did not unblock the pending read")
	}
}

func TestTCPHandlerCloseIsIdempotent(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = io.Copy(io.Discard, c)
	})
	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := conn.Read(context.Background(), make([]byte, 1)); err == nil {
		t.Fatal("read after close succeeded")
	}
	if _, err := conn.Write(context.Background(), []byte("x")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

func TestTCPHandlerByteCap(t *testing.T) {
	srv := tcpStartServer(t, func(c stdnet.Conn) {
		_, _ = c.Write([]byte("abcdefgh"))
		_, _ = io.Copy(io.Discard, c)
	})
	h := capnet.NewTCPHandler()
	policy := tcpPolicy(capability.TCPAllow{Host: srv.host, Port: srv.port})
	policy.MaxBytes = 4

	conn, err := h.Connect(context.Background(), policy, srv.host, srv.port, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if n, err := conn.Write(ctx, []byte("12345")); !errors.Is(err, capability.ErrLimit) || n != 0 {
		t.Fatalf("oversized write = (%d, %v), want (0, ErrLimit)", n, err)
	}
	if n, err := conn.Write(ctx, []byte("1234")); err != nil || n != 4 {
		t.Fatalf("at-cap write = (%d, %v), want (4, nil)", n, err)
	}

	var got []byte
	for len(got) < 4 {
		buf := make([]byte, 16)
		n, err := conn.Read(ctx, buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if n > 4 {
			t.Fatalf("single read returned %d bytes, exceeds per-invocation cap 4", n)
		}
		got = append(got, buf[:n]...)
	}
	if string(got) != "abcd" {
		t.Fatalf("read = %q, want %q", got, "abcd")
	}
}
