package relay_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/youkq95/antigravity-sni-proxy/internal/relay"
)

func buildClientHello(sni string, paddingLen int) []byte {
	var ext bytes.Buffer
	if sni != "" {
		// server_name extension (0x0000)
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&ext, binary.BigEndian, uint16(2+listLen))
		_ = binary.Write(&ext, binary.BigEndian, uint16(listLen))
		ext.WriteByte(0x00)
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(nameBytes)))
		ext.Write(nameBytes)
	}
	if paddingLen > 0 {
		// Simulate large PQ hybrid key_share / padding extension (0x0015).
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0015))
		_ = binary.Write(&ext, binary.BigEndian, uint16(paddingLen))
		ext.Write(bytes.Repeat([]byte{0x41}, paddingLen))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	body.Write(bytes.Repeat([]byte{0x11}, 32))
	body.WriteByte(0x00)                                        // session_id length
	_ = binary.Write(&body, binary.BigEndian, uint16(2))        // cipher suites length
	body.Write([]byte{0x13, 0x01})                              // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})                              // compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())
	return body.Bytes()
}

func wrapHandshakeRecords(helloBody []byte, splitAt int) []byte {
	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	n := len(helloBody)
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(helloBody)
	raw := hs.Bytes()

	wrap := func(chunk []byte) []byte {
		var rec bytes.Buffer
		rec.Write([]byte{0x16, 0x03, 0x01})
		_ = binary.Write(&rec, binary.BigEndian, uint16(len(chunk)))
		rec.Write(chunk)
		return rec.Bytes()
	}
	if splitAt > 0 && splitAt < len(raw) {
		return append(wrap(raw[:splitAt]), wrap(raw[splitAt:])...)
	}
	return wrap(raw)
}

func TestParseClientHelloSNI_StandardAndPQHybrid(t *testing.T) {
	cases := []struct {
		name    string
		sni     string
		padding int
		splitAt int
		want    string
	}{
		{name: "standard", sni: "www.googleapis.com", want: "www.googleapis.com"},
		{name: "uppercase-and-dot", sni: "OAuth2.GoogleAPIs.com.", want: "oauth2.googleapis.com"},
		{name: "fragmented-records", sni: "drive.googleapis.com", splitAt: 47, want: "drive.googleapis.com"},
		{name: "pq-hybrid-large", sni: "slides.googleapis.com", padding: 2600, splitAt: 900, want: "slides.googleapis.com"},
		{name: "missing-sni", sni: "", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := buildClientHello(tc.sni, tc.padding)
			if got := relay.ParseClientHelloSNI(body); got != tc.want {
				t.Fatalf("ParseClientHelloSNI() = %q, want %q", got, tc.want)
			}

			stream := wrapHandshakeRecords(body, tc.splitAt)
			c1, c2 := net.Pipe()
			defer c2.Close()
			go func() {
				_, _ = c1.Write(stream)
				c1.Close()
			}()
			got, prefix := relay.SniffTLSSNI(c2, 2*time.Second)
			if got != tc.want {
				t.Fatalf("SniffTLSSNI() = %q, want %q", got, tc.want)
			}
			if !bytes.Equal(prefix, stream) {
				t.Fatalf("SniffTLSSNI() prefix len=%d != stream len=%d", len(prefix), len(stream))
			}
		})
	}
}

func TestIsValidDNSName(t *testing.T) {
	valid := []string{"www.googleapis.com", "api.example.test", "sub_1.example.test."}
	invalid := []string{"", "localhost", "127.0.0.1", "2001:db8::1", "bad host.com", "a/b.com"}
	for _, s := range valid {
		if !relay.IsValidDNSName(s) {
			t.Errorf("expected valid DNS name: %q", s)
		}
	}
	for _, s := range invalid {
		if relay.IsValidDNSName(s) {
			t.Errorf("expected invalid DNS name: %q", s)
		}
	}
}

func TestParseUpstreamProxy(t *testing.T) {
	cases := []struct {
		raw      string
		wantSch  string
		wantAddr string
		wantUser string
		wantPass string
		wantErr  bool
	}{
		{raw: "127.0.0.1:7890", wantSch: "http", wantAddr: "127.0.0.1:7890"},
		{raw: "http://alice:secret@127.0.0.1:8080", wantSch: "http", wantAddr: "127.0.0.1:8080", wantUser: "alice", wantPass: "secret"},
		{raw: "socks5://127.0.0.1:1080", wantSch: "socks5", wantAddr: "127.0.0.1:1080"},
		{raw: "socks5h://bob:pw@127.0.0.1:1081", wantSch: "socks5h", wantAddr: "127.0.0.1:1081", wantUser: "bob", wantPass: "pw"},
		{raw: "ftp://127.0.0.1:21", wantErr: true},
		{raw: "http://127.0.0.1", wantErr: true},
		{raw: "", wantErr: true},
	}
	for _, tc := range cases {
		p, err := relay.ParseUpstreamProxy(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseUpstreamProxy(%q) expected error, got nil", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseUpstreamProxy(%q) unexpected error: %v", tc.raw, err)
		}
		if p.Scheme != tc.wantSch || p.Addr != tc.wantAddr || p.Username != tc.wantUser || p.Password != tc.wantPass {
			t.Errorf("ParseUpstreamProxy(%q) = %+v", tc.raw, p)
		}
	}
}

func startSelfSignedBackend(t *testing.T, dnsName, body string) (string, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				_, _ = http.ReadRequest(br)
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	return ln.Addr().String(), pool
}

func pipeBoth(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func TestRelayEndToEnd_HTTPConnect(t *testing.T) {
	const targetHost = "api.example.test"
	const expectedBody = "ok-http-connect"
	const wantUser, wantPass = "alice", "s3cr3t"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))

	backendAddr, pool := startSelfSignedBackend(t, targetHost, expectedBody)

	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Host != targetHost+":443" || req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
					return
				}
				up, err := net.Dial("tcp4", backendAddr)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				pipeBoth(conn, up)
			}(c)
		}
	}()

	upstream, err := relay.ParseUpstreamProxy("http://" + wantUser + ":" + wantPass + "@" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := relay.NewServer(relay.Config{ListenAddr: "127.0.0.1:0", Upstream: upstream})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := tls.Dial("tcp4", srv.Addr().String(), &tls.Config{
				ServerName: targetHost,
				RootCAs:    pool,
			})
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if string(b) != expectedBody {
				errCh <- fmt.Errorf("got body %q, want %q", string(b), expectedBody)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestRelayEndToEnd_SOCKS5(t *testing.T) {
	const targetHost = "drive.example.test"
	const expectedBody = "ok-socks5"
	const wantUser, wantPass = "bob", "pw123"

	backendAddr, pool := startSelfSignedBackend(t, targetHost, expectedBody)

	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02}) // require user/pass auth
				var verUlen [2]byte
				if _, err := io.ReadFull(conn, verUlen[:]); err != nil {
					return
				}
				u := make([]byte, verUlen[1])
				if _, err := io.ReadFull(conn, u); err != nil {
					return
				}
				var plen [1]byte
				if _, err := io.ReadFull(conn, plen[:]); err != nil {
					return
				}
				p := make([]byte, plen[0])
				if _, err := io.ReadFull(conn, p); err != nil {
					return
				}
				if string(u) != wantUser || string(p) != wantPass {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				if reqHdr[1] != 0x01 || reqHdr[3] != 0x03 {
					_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				var dlen [1]byte
				if _, err := io.ReadFull(conn, dlen[:]); err != nil {
					return
				}
				domain := make([]byte, dlen[0])
				if _, err := io.ReadFull(conn, domain); err != nil {
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf[:])
				if string(domain) != targetHost || port != 443 {
					_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.Dial("tcp4", backendAddr)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				pipeBoth(conn, up)
			}(c)
		}
	}()

	upstream, err := relay.ParseUpstreamProxy("socks5h://" + wantUser + ":" + wantPass + "@" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := relay.NewServer(relay.Config{ListenAddr: "127.0.0.1:0", Upstream: upstream})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	conn, err := tls.Dial("tcp4", srv.Addr().String(), &tls.Config{
		ServerName: targetHost,
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("tls.Dial via SOCKS5 relay failed: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != expectedBody {
		t.Fatalf("got body %q, want %q", string(b), expectedBody)
	}
}

func TestRelayDropsNonTLSWithoutOriginalDst(t *testing.T) {
	upstream, _ := relay.ParseUpstreamProxy("http://127.0.0.1:1") // unreachable
	srv, err := relay.NewServer(relay.Config{ListenAddr: "127.0.0.1:0", Upstream: upstream})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	conn, err := net.DialTimeout("tcp4", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, err = conn.Read(buf)
	if err == nil || (!strings.Contains(err.Error(), "EOF") && err != io.EOF) {
		t.Fatalf("expected clean EOF drop, got %v", err)
	}
}
