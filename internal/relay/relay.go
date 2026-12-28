package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configures a local TLS-SNI relay Server.
type Config struct {
	ListenAddr   string
	Upstream     *UpstreamProxy
	DialTimeout  time.Duration
	SniffTimeout time.Duration
	Verbose      bool
	Logger       *log.Logger
}

// Server accepts REDIRECTed TCP connections, extracts the plaintext TLS SNI
// hostname without terminating TLS, and forwards the raw byte stream to an
// upstream HTTP CONNECT or SOCKS5 proxy.
type Server struct {
	cfg    Config
	ln     *net.TCPListener
	lnAddr *net.TCPAddr
	logger *log.Logger
	mu     sync.Mutex
	closed bool
}

// NewServer binds ListenAddr and returns a ready Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("upstream proxy is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:10809"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.SniffTimeout <= 0 {
		cfg.SniffTimeout = 500 * time.Millisecond
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	lnAddr, err := net.ResolveTCPAddr("tcp4", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen addr %q: %w", cfg.ListenAddr, err)
	}
	ln, err := net.ListenTCP("tcp4", lnAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s failed: %w", cfg.ListenAddr, err)
	}
	return &Server{
		cfg:    cfg,
		ln:     ln,
		lnAddr: ln.Addr().(*net.TCPAddr),
		logger: logger,
	}, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() net.Addr {
	return s.ln.Addr()
}

// Close closes the underlying listener.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.ln.Close()
}

// Serve runs the accept loop until ctx is canceled or Close is called.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	for {
		conn, err := s.ln.AcceptTCP()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			s.logger.Printf("accept error: %v", err)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(clientConn *net.TCPConn) {
	defer clientConn.Close()
	_ = clientConn.SetNoDelay(true)
	_ = clientConn.SetKeepAlive(true)
	_ = clientConn.SetKeepAlivePeriod(30 * time.Second)

	origIP, origPort := getOriginalDst(clientConn)
	dstPort := "443"
	fallbackTarget := ""
	isSelf := origIP != nil && origIP.Equal(s.lnAddr.IP) && origPort == s.lnAddr.Port
	if origIP != nil && origPort > 0 && !isSelf {
		dstPort = strconv.Itoa(origPort)
		fallbackTarget = net.JoinHostPort(origIP.String(), dstPort)
	}

	sni, prefix := SniffTLSSNI(clientConn, s.cfg.SniffTimeout)
	target := ""
	if sni != "" && IsValidDNSName(sni) {
		target = net.JoinHostPort(sni, dstPort)
	} else if fallbackTarget != "" {
		target = fallbackTarget
	} else {
		if s.cfg.Verbose {
			s.logger.Printf("drop connection from %s: no TLS SNI and no valid SO_ORIGINAL_DST", clientConn.RemoteAddr())
		}
		return
	}

	if s.cfg.Verbose {
		s.logger.Printf("relay %s -> %s (orig=%s) via %s", clientConn.RemoteAddr(), target, fallbackTarget, s.cfg.Upstream.Redacted())
	}

	upConn, bufferedExtra, err := s.cfg.Upstream.Dial(target, s.cfg.DialTimeout)
	if err != nil {
		s.logger.Printf("upstream %s %s failed: %v", s.cfg.Upstream.Redacted(), target, err)
		return
	}
	defer upConn.Close()
	if tcpUp, ok := upConn.(*net.TCPConn); ok {
		_ = tcpUp.SetNoDelay(true)
		_ = tcpUp.SetKeepAlive(true)
		_ = tcpUp.SetKeepAlivePeriod(30 * time.Second)
	}

	if len(prefix) > 0 {
		if _, err := upConn.Write(prefix); err != nil {
			return
		}
	}
	if len(bufferedExtra) > 0 {
		if _, err := clientConn.Write(bufferedExtra); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientConn)
		if tcpUp, ok := upConn.(*net.TCPConn); ok {
			_ = tcpUp.CloseWrite()
		} else {
			_ = upConn.SetDeadline(time.Now())
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upConn)
		_ = clientConn.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

// CheckTargets starts an ephemeral local relay and performs real TLS handshakes
// (with full system root CA verification) against each target host through the
// upstream proxy, verifying end-to-end SNI extraction and zero-decryption relay.
func CheckTargets(ctx context.Context, upstream *UpstreamProxy, targets []string, timeout time.Duration, logger *log.Logger) error {
	if logger == nil {
		logger = log.Default()
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstream:     upstream,
		DialTimeout:  timeout,
		SniffTimeout: 500 * time.Millisecond,
		Logger:       logger,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_ = srv.Serve(runCtx)
	}()

	var failed int
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		host := raw
		if h, _, splitErr := net.SplitHostPort(raw); splitErr == nil {
			host = h
		}
		dialer := &net.Dialer{Timeout: timeout}
		tlsCfg := &tls.Config{ServerName: host}
		conn, err := tls.DialWithDialer(dialer, "tcp4", srv.Addr().String(), tlsCfg)
		if err != nil {
			logger.Printf("FAIL %s via %s: %v", host, upstream.Redacted(), err)
			failed++
			continue
		}
		state := conn.ConnectionState()
		certInfo := "no-peer-cert"
		if len(state.PeerCertificates) > 0 {
			certInfo = state.PeerCertificates[0].Subject.CommonName
		}
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		buf := make([]byte, 128)
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, _ := conn.Read(buf)
		statusLine := ""
		if n > 0 {
			if idx := strings.IndexByte(string(buf[:n]), '\n'); idx >= 0 {
				statusLine = strings.TrimSpace(string(buf[:idx]))
			} else {
				statusLine = strings.TrimSpace(string(buf[:n]))
			}
		}
		conn.Close()
		logger.Printf("OK   %s (TLS %s, cert CN=%q, resp=%q)", host, tlsVersionName(state.Version), certInfo, statusLine)
	}
	if failed > 0 {
		return fmt.Errorf("%d target check(s) failed", failed)
	}
	return nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
