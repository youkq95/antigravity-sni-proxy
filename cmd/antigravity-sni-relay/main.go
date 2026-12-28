package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/youkq95/antigravity-sni-proxy/internal/relay"
)

var version = "dev"

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:10809", "Local loopback listen address for nftables-redirected TCP 443")
	proxyRaw := flag.String("proxy", "http://127.0.0.1:7890", "Upstream proxy URL (http://, socks5://, socks5h://, or host:port)")
	dialTimeout := flag.Duration("dial-timeout", 10*time.Second, "Timeout for connecting to the upstream proxy")
	sniffTimeout := flag.Duration("sniff-timeout", 500*time.Millisecond, "Timeout for reading the TLS ClientHello SNI")
	checkList := flag.String("check", "", "Comma-separated domains to verify end-to-end TLS-SNI relay via -proxy and exit")
	verbose := flag.Bool("verbose", false, "Log each relayed connection")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("antigravity-sni-relay %s\n", version)
		return
	}

	upstream, err := relay.ParseUpstreamProxy(*proxyRaw)
	if err != nil {
		log.Fatalf("invalid -proxy: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if strings.TrimSpace(*checkList) != "" {
		targets := strings.Split(*checkList, ",")
		if err := relay.CheckTargets(ctx, upstream, targets, *dialTimeout, log.New(os.Stdout, "", 0)); err != nil {
			os.Exit(1)
		}
		return
	}

	srv, err := relay.NewServer(relay.Config{
		ListenAddr:   *listenAddr,
		Upstream:     upstream,
		DialTimeout:  *dialTimeout,
		SniffTimeout: *sniffTimeout,
		Verbose:      *verbose,
	})
	if err != nil {
		log.Fatalf("%v", err)
	}
	log.Printf("antigravity-sni-relay %s listening on %s -> upstream %s", version, srv.Addr(), upstream.Redacted())
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
