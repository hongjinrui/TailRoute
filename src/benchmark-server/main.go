package main

import (
	"bytes"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

func benchmarkHandler(payload []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/routebench.bin" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodHead && r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "routebench.bin", time.Time{}, bytes.NewReader(payload))
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "Numeric Tailscale IPv4 and port to listen on")
	flag.Parse()
	host, port, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatal("Use -listen TAILSCALE_IP:PORT")
	}
	ip, err := netip.ParseAddr(host)
	p, e := strconv.Atoi(port)
	if err != nil || !ip.Is4() || (!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !ip.IsLoopback()) || e != nil || p < 1024 || p > 65535 {
		log.Fatal("Use a local Tailscale IPv4 address and a port from 1024 to 65535")
	}
	payload := make([]byte, 1<<20)
	if _, err = rand.Read(payload); err != nil {
		log.Fatal("Could not initialize benchmark data")
	}
	server := &http.Server{Addr: *listen, Handler: benchmarkHandler(payload), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	fmt.Printf("TailRoute benchmark: http://%s/routebench.bin (1 MiB in memory)\n", *listen)
	log.Fatal(server.ListenAndServe())
}
