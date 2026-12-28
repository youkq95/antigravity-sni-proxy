package relay

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// UpstreamProxy describes a local HTTP CONNECT or SOCKS5 upstream proxy.
type UpstreamProxy struct {
	Scheme   string
	Addr     string
	Username string
	Password string
}

// ParseUpstreamProxy parses http://[user:pass@]host:port,
// socks5://[user:pass@]host:port, socks5h://[user:pass@]host:port, or bare
// host:port (which defaults to http).
func ParseUpstreamProxy(raw string) (*UpstreamProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("upstream proxy address is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (expected http, socks5, or socks5h)", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return nil, fmt.Errorf("upstream proxy %q must include both host and port", raw)
	}
	if pnum, err := strconv.Atoi(port); err != nil || pnum < 1 || pnum > 65535 {
		return nil, fmt.Errorf("invalid upstream proxy port %q", port)
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return &UpstreamProxy{
		Scheme:   scheme,
		Addr:     net.JoinHostPort(host, port),
		Username: user,
		Password: pass,
	}, nil
}

// Redacted returns a log-safe representation without embedded credentials.
func (p *UpstreamProxy) Redacted() string {
	return p.Scheme + "://" + p.Addr
}

// Dial opens a tunnel to target (host:port) through the upstream proxy. It
// returns the tunnel connection plus any trailing bytes that may have been
// buffered by the handshake reader.
func (p *UpstreamProxy) Dial(target string, timeout time.Duration) (net.Conn, []byte, error) {
	switch p.Scheme {
	case "http":
		return p.dialHTTPConnect(target, timeout)
	case "socks5", "socks5h":
		return p.dialSOCKS5(target, timeout)
	default:
		return nil, nil, fmt.Errorf("unsupported proxy scheme %q", p.Scheme)
	}
}

func (p *UpstreamProxy) dialHTTPConnect(target string, timeout time.Duration) (net.Conn, []byte, error) {
	conn, err := net.DialTimeout("tcp", p.Addr, timeout)
	if err != nil {
		return nil, nil, err
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if p.Username != "" || p.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, nil, fmt.Errorf("proxy HTTP CONNECT status %s", resp.Status)
	}

	var extra []byte
	if n := br.Buffered(); n > 0 {
		peeked, _ := br.Peek(n)
		extra = append([]byte(nil), peeked...)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, extra, nil
}

func (p *UpstreamProxy) dialSOCKS5(target string, timeout time.Duration) (net.Conn, []byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid target %q: %w", target, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, nil, fmt.Errorf("invalid target port %q", portStr)
	}

	conn, err := net.DialTimeout("tcp", p.Addr, timeout)
	if err != nil {
		return nil, nil, err
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	useAuth := p.Username != "" || p.Password != ""
	var greeting []byte
	if useAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		conn.Close()
		return nil, nil, err
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if methodResp[0] != 0x05 {
		conn.Close()
		return nil, nil, fmt.Errorf("socks5 invalid version %d", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if !useAuth {
			conn.Close()
			return nil, nil, fmt.Errorf("socks5 proxy requires username/password authentication")
		}
		if len(p.Username) > 255 || len(p.Password) > 255 {
			conn.Close()
			return nil, nil, fmt.Errorf("socks5 credentials exceed 255 bytes")
		}
		authReq := make([]byte, 0, 3+len(p.Username)+len(p.Password))
		authReq = append(authReq, 0x01, byte(len(p.Username)))
		authReq = append(authReq, p.Username...)
		authReq = append(authReq, byte(len(p.Password)))
		authReq = append(authReq, p.Password...)
		if _, err := conn.Write(authReq); err != nil {
			conn.Close()
			return nil, nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			conn.Close()
			return nil, nil, err
		}
		if authResp[1] != 0x00 {
			conn.Close()
			return nil, nil, fmt.Errorf("socks5 authentication failed (status 0x%02x)", authResp[1])
		}
	default:
		conn.Close()
		return nil, nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", methodResp[1])
	}

	// Build RFC 1928 CONNECT request (always send ATYP=0x03 for domain names so
	// the upstream proxy handles DNS resolution).
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, nil, fmt.Errorf("socks5 hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if hdr[0] != 0x05 {
		conn.Close()
		return nil, nil, fmt.Errorf("socks5 invalid reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		conn.Close()
		return nil, nil, fmt.Errorf("socks5 CONNECT failed (reply code 0x%02x)", hdr[1])
	}

	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			conn.Close()
			return nil, nil, err
		}
		skip = int(dlen[0]) + 2
	default:
		conn.Close()
		return nil, nil, fmt.Errorf("socks5 unknown reply address type 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		conn.Close()
		return nil, nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil, nil
}
