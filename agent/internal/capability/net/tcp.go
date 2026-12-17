// Package net implements the ADR-0010 network capabilities for pack handlers.
//
// This file covers net_tcp: raw TCP with an exact host:port allowlist, optional
// host-terminated TLS with mandatory verification, and per-operation deadlines
// derived from the host policy. The capability broker owns the per-invocation
// handle table and the connection/byte counters; this handler is the transport
// implementation and repeats the allowlist check as defense in depth.
package net

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// TCPDialer opens the underlying TCP connection used by TCPHandler. It is
// injectable for tests; *stdnet.Dialer satisfies it.
type TCPDialer interface {
	DialContext(ctx context.Context, network, address string) (stdnet.Conn, error)
}

// TCPHandlerOptions tunes a TCPHandler. The zero value is production-safe:
// system roots, the standard TCP dialer, and mandatory TLS verification.
//
// RootCAs, TLSConfig, and Dialer are injection points for tests (for example a
// local TLS listener with a test CA). They must not be used to weaken
// production behavior: the handler always clears InsecureSkipVerify, forces a
// ServerName, and requires TLS 1.2 or newer.
type TCPHandlerOptions struct {
	// RootCAs overrides the certificate pool used to verify TLS peers.
	RootCAs *x509.CertPool
	// TLSConfig supplies a base client configuration (tests only). The handler
	// clones it and re-enforces verification and the minimum TLS version.
	TLSConfig *tls.Config
	// Dialer overrides the TCP dialer (tests only).
	Dialer TCPDialer
}

// TCPHandler implements capability.TCPHandler for the net_tcp grant. It is the
// transport layer only: the broker performs the per-call capability checks,
// owns the handle table, and enforces the per-invocation connection and byte
// limits. Connect still checks the exact host:port:tls allowlist itself so a
// broker bug cannot turn into an unrestricted dialer.
type TCPHandler struct {
	rootCAs   *x509.CertPool
	tlsConfig *tls.Config
	dialer    TCPDialer
}

var _ capability.TCPHandler = (*TCPHandler)(nil)

// NewTCPHandler builds the net_tcp handler. At most the first options value is
// honored, so production wiring can call NewTCPHandler() without arguments.
func NewTCPHandler(opts ...TCPHandlerOptions) *TCPHandler {
	h := &TCPHandler{dialer: &stdnet.Dialer{}}
	if len(opts) == 0 {
		return h
	}
	o := opts[0]
	h.rootCAs = o.RootCAs
	if o.TLSConfig != nil {
		h.tlsConfig = o.TLSConfig.Clone()
	}
	if o.Dialer != nil {
		h.dialer = o.Dialer
	}
	return h
}

// RegisterTCP installs the production net_tcp handler through
// capability.RegisterTCPHandler. Registration only wires the transport: the
// capability stays default-deny until the host profile grants net_tcp and
// allowlists destinations.
func RegisterTCP() {
	capability.RegisterTCPHandler(NewTCPHandler())
}

// Connect dials one allowlisted destination. The policy timeout bounds the
// dial and TLS handshake; the returned connection applies the same timeout to
// every read and write, unless the caller context has an earlier deadline.
func (h *TCPHandler) Connect(ctx context.Context, policy capability.TCPPolicy, host string, port int, useTLS bool) (capability.TCPConn, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: nil tcp handler", capability.ErrUnavailable)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", capability.ErrInvalid)
	}
	if err := tcpValidateDialTarget(host, port); err != nil {
		return nil, err
	}
	if !tcpAllowlistMatch(policy, host, port, useTLS) {
		return nil, fmt.Errorf("%w: tcp %s:%d tls=%t not allowlisted", capability.ErrDenied, host, port, useTLS)
	}

	timeout := policy.TimeoutDuration()
	if timeout <= 0 {
		timeout = capability.DefaultTCPTimeout
	}
	maxBytes := policy.MaxBytes
	if maxBytes <= 0 {
		maxBytes = capability.DefaultTCPMaxBytes
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := h.dialer
	if dialer == nil {
		dialer = &stdnet.Dialer{}
	}
	addr := stdnet.JoinHostPort(host, strconv.Itoa(port))
	raw, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: tcp dial %s: %w", capability.ErrIO, addr, err)
	}

	conn := raw
	if useTLS {
		tlsConn := tls.Client(raw, h.tlsConfigFor(host))
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("%w: tcp tls handshake %s: %w", capability.ErrIO, addr, err)
		}
		conn = tlsConn
	}
	return &tcpConn{conn: conn, timeout: timeout, maxBytes: maxBytes}, nil
}

// tlsConfigFor builds the per-connection TLS configuration. Verification is
// never optional, and TLS 1.2 is the floor even when a test-supplied base
// config asks for less.
func (h *TCPHandler) tlsConfigFor(host string) *tls.Config {
	cfg := &tls.Config{}
	if h.tlsConfig != nil {
		cfg = h.tlsConfig.Clone()
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	cfg.InsecureSkipVerify = false
	cfg.ServerName = host
	if h.rootCAs != nil {
		cfg.RootCAs = h.rootCAs
	}
	return cfg
}

// tcpAllowlistMatch applies the exact {host, port, tls} policy match used by
// the broker. Host comparison is case-insensitive because DNS names are.
func tcpAllowlistMatch(policy capability.TCPPolicy, host string, port int, useTLS bool) bool {
	for _, entry := range policy.Allow {
		if entry.Port != port || entry.TLS != useTLS {
			continue
		}
		if strings.EqualFold(entry.Host, host) {
			return true
		}
	}
	return false
}

// tcpValidateDialTarget rejects malformed guest-supplied targets before the
// allowlist check, so a policy typo cannot be reached through a malformed host.
func tcpValidateDialTarget(host string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: tcp port %d is outside 1..65535", capability.ErrInvalid, port)
	}
	if host == "" || len(host) > 255 {
		return fmt.Errorf("%w: invalid tcp host %q", capability.ErrInvalid, host)
	}
	if strings.ContainsAny(host, " \t\r\n\x00/?#@[]") || strings.Contains(host, "://") {
		return fmt.Errorf("%w: invalid tcp host %q", capability.ErrInvalid, host)
	}
	// A colon is only valid in a bare IPv6 literal; host:port belongs in the
	// separate port argument.
	if strings.Contains(host, ":") && stdnet.ParseIP(host) == nil {
		return fmt.Errorf("%w: invalid tcp host %q", capability.ErrInvalid, host)
	}
	return nil
}

// tcpConn is one policy-checked connection. Read and Write apply the policy
// timeout (or an earlier caller deadline) per operation and honor context
// cancellation; Close is idempotent because the broker closes every handle at
// teardown and a guest may also close it explicitly.
type tcpConn struct {
	conn     stdnet.Conn
	timeout  time.Duration
	maxBytes int

	closeOnce sync.Once
	closeErr  error
}

// Read reads at most len(buf) bytes, clamped to the per-invocation byte cap.
func (c *tcpConn) Read(ctx context.Context, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if ctx == nil {
		return 0, fmt.Errorf("%w: nil context", capability.ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if c.maxBytes > 0 && len(buf) > c.maxBytes {
		buf = buf[:c.maxBytes]
	}
	if err := c.conn.SetReadDeadline(c.deadline(ctx)); err != nil {
		return 0, fmt.Errorf("%w: tcp read deadline: %w", capability.ErrIO, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetReadDeadline(time.Now()) })
	n, err := c.conn.Read(buf)
	stop()
	if err != nil {
		return n, tcpWrapIO("read", c.timeout, ctx, err)
	}
	return n, nil
}

// Write writes data, rejecting a single write larger than the per-invocation
// byte cap before anything is sent.
func (c *tcpConn) Write(ctx context.Context, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if ctx == nil {
		return 0, fmt.Errorf("%w: nil context", capability.ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if c.maxBytes > 0 && len(data) > c.maxBytes {
		return 0, fmt.Errorf("%w: tcp write %d bytes exceeds per-invocation cap %d", capability.ErrLimit, len(data), c.maxBytes)
	}
	if err := c.conn.SetWriteDeadline(c.deadline(ctx)); err != nil {
		return 0, fmt.Errorf("%w: tcp write deadline: %w", capability.ErrIO, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetWriteDeadline(time.Now()) })
	n, err := c.conn.Write(data)
	stop()
	if err != nil {
		return n, tcpWrapIO("write", c.timeout, ctx, err)
	}
	return n, nil
}

// Close closes the connection. Repeated calls return the first result and never
// panic.
func (c *tcpConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

// deadline is the earlier of the per-operation policy timeout and the caller
// context deadline.
func (c *tcpConn) deadline(ctx context.Context) time.Time {
	d := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(d) {
		return ctxDeadline
	}
	return d
}

// tcpWrapIO maps transport failures to broker status classes while preserving
// the underlying error for callers: cancellation wins, clean EOF stays EOF,
// and timeouts become a legible i/o error.
func tcpWrapIO(op string, timeout time.Duration, ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, io.EOF) {
		return io.EOF
	}
	var netErr stdnet.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: tcp %s timeout after %s", capability.ErrIO, op, timeout)
	}
	return fmt.Errorf("%w: tcp %s: %w", capability.ErrIO, op, err)
}
