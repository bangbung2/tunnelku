// Command engine is the TunnelKu client CLI (desktop/test wrapper
// around tunnelku/internal/engine).
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"tunnelku/internal/engine"
	"tunnelku/internal/qtype"
)

func main() {
	var (
		resolver  = flag.String("resolver", "1.1.1.1:53", "resolver host:port")
		domain    = flag.String("domain", "", "tunnel domain (required)")
		password  = flag.String("password", "", "account password (required)")
		socksAddr = flag.String("socks", "127.0.0.1:18080", "local socks5 listen addr")
		pollMs    = flag.Int("poll-ms", 100, "poll interval ms when idle")
		inflight  = flag.Int("inflight", 64, "max in-flight dns queries")
		sockets   = flag.Int("sockets", 2, "parallel udp sockets to resolver")
		debug     = flag.Bool("debug", false, "packet debug logs")
		qtypes    = flag.String("qtypes", "99,49", "transport qtypes csv (codes or names), e.g. 99,49,10,16")
	)
	flag.Parse()
	if *domain == "" || *password == "" {
		log.Fatalf("usage: engine -domain <tunnel-domain> -password <pw> [-resolver host:port]")
	}
	e, err := engine.Start(engine.Config{
		Resolver: *resolver, Domain: *domain, Password: *password,
		SocksAddr: *socksAddr, PollMs: *pollMs, Inflight: *inflight,
		Sockets: *sockets, Debug: *debug,
		QTypes: qtype.ParseQTypes(*qtypes),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer e.Close()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("[engine] shutting down")
}
