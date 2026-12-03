package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

const target = "100.64.0.20"

var privateProxy = "http://127.0.0.1:17897"
var probePort = 8080
var probePath = "/routebench.bin"

var permitted = netip.MustParseAddr(target)

func allowedTarget(network, address string) bool {
	if network != "tcp" && network != "tcp4" && network != "udp" && network != "udp4" {
		return false
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip != permitted {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}
func atomicJSON(filename string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(filename), ".pair-status-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, filename)
}

type status struct {
	SchemaVersion        int
	Pid                  int
	ProcessStartedUtc    string
	SessionId            string
	State                string
	UpdatedUtc           string
	ExpiresUtc           string
	Target               string
	TargetNodeID         string
	TargetVerified       bool
	BackendState         string
	AuthURL              string
	TailscaleIPs         []string
	SocksAddress         string
	HttpAddress          string
	ControlAddress       string
	LifetimeSeconds      int
	IdentityVerified     bool
	ForwardedConnections int64
	RejectedDestinations int64
	Mode                 string
	Error                string
}
type guardedState struct {
	sync.Mutex
	value    status
	filename string
}

func (s *guardedState) change(f func(*status)) {
	s.Lock()
	defer s.Unlock()
	f(&s.value)
	s.value.UpdatedUtc = time.Now().UTC().Format(time.RFC3339Nano)
	_ = atomicJSON(s.filename, s.value)
}

func checkDirectory(dir string) error {
	if err := verifyNoReparseAncestors(dir); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) || (filepath.Base(dir) != "tailroute-client" && !isProductionStateDir(dir)) {
		return errors.New("state directory must be absolute and end in tailroute-client")
	}
	for p := dir; ; p = filepath.Dir(p) {
		fi, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("state directory must not traverse symlinks")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	if isProductionStateDir(dir) {
		return verifyProductionACL(dir)
	}
	// Launcher must establish a protected ACL before any authentication or state
	// write. Windows modes alone do not establish the required account ACL.
	if _, err := os.Stat(filepath.Join(dir, "acl-verified.json")); err != nil {
		return errors.New("launcher ACL verification receipt missing")
	}
	return nil
}
func main() {
	run := flag.Bool("run", false, "Start this independent node; default only checks configuration")
	dir := flag.String("state-dir", "", "Existing protected independent state directory ending in tailroute-client")
	ttl := flag.Int("ttl-seconds", -1, "Compatibility alias: workspace lifetime 900 seconds")
	lifetime := flag.Int("lifetime", 900, "900 seconds; zero only in protected production state")
	enroll := flag.Bool("enroll", false, "Explicit initial workspace enrollment or adoption of existing independent identity")
	targetIP := flag.String("target-ip", target, "Selected target numeric tailnet IPv4")
	targetNodeID := flag.String("target-node-id", "", "Expected stable peer NodeID; forwarding disabled until verified")
	proxyPort := flag.Int("proxy-port", 17897, "Private loopback HTTP proxy port")
	probePortFlag := flag.Int("probe-port", 8080, "Target HTTP benchmark port")
	probePathFlag := flag.String("probe-path", "/routebench.bin", "Target public benchmark path")
	hostname := flag.String("hostname", "tailroute-client", "Persistent auxiliary device name")
	flag.Parse()
	if *proxyPort < 1 || *proxyPort > 65535 || *probePortFlag < 1 || *probePortFlag > 65535 || !validProbeResourcePath(*probePathFlag) {
		fmt.Fprintln(os.Stderr, "Invalid probe or proxy configuration")
		os.Exit(2)
	}
	privateProxy = "http://127.0.0.1:" + strconv.Itoa(*proxyPort)
	probePort, probePath = *probePortFlag, *probePathFlag
	if !*run {
		fmt.Println(`{"State":"PreparedOnly","Mode":"AuthenticatedLoopbackTCPUDP;PeerIdentityRequired;NoOsRoutes"}`)
		return
	}
	policy, err := newPeerPolicy(*targetIP, *targetNodeID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid selected peer binding")
		os.Exit(2)
	}
	permitted = policy.ip
	if *ttl != -1 {
		*lifetime = *ttl
	}
	if err := validateLifetime(*dir, *lifetime); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(2)
	}
	if err := checkDirectory(*dir); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(2)
	}
	identity, err := prepareIdentity(*dir, *enroll)
	if err != nil {
		_ = atomicJSON(filepath.Join(*dir, "status.json"), map[string]any{"Pid": os.Getpid(), "State": "IdentityBlocked", "Error": err.Error()})
		fmt.Fprintln(os.Stderr, "Independent identity validation failed")
		return
	}
	// These are process-local only. Never inherit an auth key, exit node or proxy
	// for a different program. Original daemon state is never loaded or cloned.
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TS_CONTROL_URL", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		os.Unsetenv(k)
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		os.Setenv(k, privateProxy)
	}
	envknob.SetNoLogsNoSupport()
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	expires := ""
	if *lifetime > 0 {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(*lifetime)*time.Second)
		expires = time.Now().Add(time.Duration(*lifetime) * time.Second).UTC().Format(time.RFC3339)
	}
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	go func() {
		select {
		case <-signals:
			cancel()
		case <-ctx.Done():
		}
	}()
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		os.Exit(3)
	}
	token := hex.EncodeToString(tokenBytes)
	sessionBytes := make([]byte, 16)
	if _, err = rand.Read(sessionBytes); err != nil {
		os.Exit(3)
	}
	sessionID := hex.EncodeToString(sessionBytes)
	processStart, err := ownProcessStartedUTC()
	if err != nil {
		os.Exit(3)
	}
	controlBytes := make([]byte, 32)
	if _, err = rand.Read(controlBytes); err != nil {
		os.Exit(3)
	}
	controlToken := hex.EncodeToString(controlBytes)
	probeBytes := make([]byte, 32)
	if _, err = rand.Read(probeBytes); err != nil {
		return
	}
	meter := &trafficMeter{marker: hex.EncodeToString(probeBytes)}
	st := &guardedState{filename: filepath.Join(*dir, "status.json"), value: status{SchemaVersion: 1, Pid: os.Getpid(), ProcessStartedUtc: processStart, SessionId: sessionID, State: "Starting", Target: policy.ip.String(), TargetNodeID: policy.nodeID, Mode: "IndependentIdentity;TCPUDPOutbound;NoOsRoutes;NoReverseInitiation;NoICMP", ExpiresUtc: expires, LifetimeSeconds: *lifetime}}

	st.change(func(s *status) {})
	discard := func(string, ...any) {}
	srv := &tsnet.Server{Dir: filepath.Join(*dir, "tsnet-state"), Hostname: *hostname, Logf: discard, UserLogf: discard}
	if err := srv.Start(); err != nil {
		st.change(func(s *status) { s.State = "Failed"; s.Error = "IndependentNodeStartFailed" })
		return
	}
	defer srv.Close()
	lc, err := srv.LocalClient()
	if err != nil {
		st.change(func(s *status) { s.State = "Failed"; s.Error = "IndependentLocalClientFailed" })
		return
	}
	relayPolicy := &pairRelayPolicy{source: lc, sink: srv.Sys().MagicSock.Get()}
	var forwarded, rejected atomic.Int64
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if !allowedTarget(network, address) {
			rejected.Add(1)
			return nil, errors.New("target not allowed")
		}
		// Refresh the stable identity binding for each new TCP flow or UDP port.
		// The public tsnet Dial API still addresses an IP, so this is a checked
		// snapshot, not an atomic NodeID-addressed dial primitive.
		identityCtx, identityCancel := context.WithTimeout(ctx, 2*time.Second)
		identitySnapshot, identityErr := lc.Status(identityCtx)
		identityCancel()
		if identityErr != nil {
			policy.verified.Store(false)
		} else {
			policy.update(identitySnapshot)
			if identity.observe(identitySnapshot) != nil {
				policy.verified.Store(false)
			}
		}
		if !policy.verified.Load() || !identity.ready.Load() {
			rejected.Add(1)
			return nil, errors.New("peer identity unavailable")
		}
		bounded, c := context.WithTimeout(ctx, 15*time.Second)
		defer c()
		conn, e := srv.Dial(bounded, network, address)
		if e == nil {
			forwarded.Add(1)
		}
		if e != nil {
			return nil, e
		}
		return &peerBoundConn{Conn: conn, policy: policy, identity: identity}, nil
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		st.change(func(s *status) { s.State = "Failed"; s.Error = "LoopbackListenFailed" })
		return
	}
	defer socksLn.Close()
	go serveSOCKS(ctx, socksLn, token, dial, meter)
	controlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		st.change(func(s *status) { s.State = "Failed"; s.Error = "ControlListenFailed" })
		return
	}
	defer controlLn.Close()
	controlHandler := newControlHandler(lc, policy, controlToken, identity, controlInstance{Pid: os.Getpid(), StartedUtc: processStart, SessionId: sessionID}, meter)
	controlServer := &http.Server{Handler: controlHandler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	defer controlServer.Close()
	go func() { _ = controlServer.Serve(controlLn) }()
	if err = atomicJSON(filepath.Join(*dir, "local-access.json"), map[string]string{"Username": "pair", "Password": token, "ControlAddress": controlLn.Addr().String(), "ControlToken": controlToken, "Pid": strconv.Itoa(os.Getpid()), "SessionId": sessionID}); err != nil {
		return
	}
	controlPort := controlLn.Addr().(*net.TCPAddr).Port
	if err = atomicJSON(filepath.Join(*dir, "control-access.json"), map[string]any{"SchemaVersion": 1, "Host": "127.0.0.1", "Port": controlPort, "Secret": controlToken, "Pid": os.Getpid(), "StartedUtc": processStart, "SessionId": sessionID, "ApplicationMeterSchema": 1, "ProbeMarker": meter.marker}); err != nil {
		return
	}
	st.change(func(s *status) { s.ControlAddress = controlLn.Addr().String() })
	targetURL, _ := url.Parse("http://" + policy.ip.String() + ":" + strconv.Itoa(probePort))
	preview := httputil.NewSingleHostReverseProxy(targetURL)
	preview.Transport = &http.Transport{Proxy: nil, DialContext: dial, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 15 * time.Second}
	originalDirector := preview.Director
	preview.Director = func(r *http.Request) {
		originalDirector(r)
		r.Host = targetURL.Host
		r.Header.Del("Authorization")
		r.Header.Del("Proxy-Authorization")
		r.Header.Del("X-Forwarded-For")
	}
	preview.ErrorHandler = func(w http.ResponseWriter, r *http.Request, e error) {
		http.Error(w, "Independent route unavailable", http.StatusBadGateway)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte("pair")) != 1 || subtle.ConstantTimeCompare([]byte(p), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Pair proof"`)
			http.Error(w, "Authentication required", 401)
			return
		}
		if r.URL.Path == "/_pair/stop" {
			if r.Method != "POST" {
				http.Error(w, "POST required", 405)
				return
			}
			w.WriteHeader(204)
			cancel()
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "Proof is read-only", 405)
			return
		}
		// This HTTP preview is an optional read-only test. General selected-target
		// TCP remains available via authenticated SOCKS, without a URL allowlist.
		if r.URL.Path != probePath && r.URL.Path != "/login" {
			http.NotFound(w, r)
			return
		}
		preview.ServeHTTP(w, r)
	})
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		st.change(func(s *status) { s.State = "Failed"; s.Error = "PreviewListenFailed" })
		return
	}
	defer httpLn.Close()
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16384}
	go func() { _ = hs.Serve(httpLn) }()
	st.change(func(s *status) {
		s.State = "NeedsLogin"
		s.SocksAddress = socksLn.Addr().String()
		s.HttpAddress = httpLn.Addr().String()
	})
	fmt.Println(`{"State":"Started","AuthURLLocation":"protected status.json","GlobalSettingsChanged":false}`)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		probeCtx, probeCancel := context.WithTimeout(ctx, 2*time.Second)
		snapshot, e := lc.Status(probeCtx)
		probeCancel()
		if e == nil {
			if identityErr := identity.observe(snapshot); identityErr != nil {
				policy.verified.Store(false)
				cancel()
				_ = socksLn.Close()
				_ = hs.Close()
				st.change(func(s *status) {
					s.State = "IdentityMismatch"
					s.Error = identityErr.Error()
					s.IdentityVerified = false
				})
				return
			}
			policy.update(snapshot)
			if snapshot.BackendState == "Running" && identity.ready.Load() {
				advertised := ""
				if snapshot.Self != nil {
					advertised = snapshot.Self.Relay
				}
				if relayErr := relayPolicy.maintain(ctx, advertised, time.Now()); relayErr != nil {
					policy.verified.Store(false)
				}
			}
			st.change(func(s *status) {
				s.IdentityVerified = identity.ready.Load()
				s.TargetVerified = policy.verified.Load() && identity.ready.Load()
				s.BackendState = snapshot.BackendState
				s.AuthURL = snapshot.AuthURL
				s.TailscaleIPs = nil
				for _, ip := range snapshot.TailscaleIPs {
					s.TailscaleIPs = append(s.TailscaleIPs, ip.String())
				}
				s.State = snapshot.BackendState
				s.ForwardedConnections = forwarded.Load()
				s.RejectedDestinations = rejected.Load()
			})
		}
		if e != nil {
			policy.verified.Store(false)
			identity.ready.Store(false)
			st.change(func(s *status) { s.TargetVerified = false })
		}
		select {
		case <-ctx.Done():
			_ = socksLn.Close()
			_ = hs.Close()
			st.change(func(s *status) { s.State = "Stopped"; s.AuthURL = "" })
			return
		case <-ticker.C:
		}
	}
}
