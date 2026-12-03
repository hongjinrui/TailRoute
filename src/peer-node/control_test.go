package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type fakeAux struct {
	s       *ipnstate.Status
	actions []string
	pings   int
	target  netip.Addr
}

func (f *fakeAux) Status(context.Context) (*ipnstate.Status, error) { return f.s, nil }
func (f *fakeAux) Ping(_ context.Context, ip netip.Addr, kind tailcfg.PingType) (*ipnstate.PingResult, error) {
	f.pings++
	f.target = ip
	if kind != tailcfg.PingTSMP {
		panic("unexpected ping type")
	}
	return &ipnstate.PingResult{IP: ip.String(), LatencySeconds: 0.05, NodeName: "PRIVATE-DO-NOT-RETURN", Endpoint: "PRIVATE-DO-NOT-RETURN"}, nil
}
func (f *fakeAux) DebugActionBody(_ context.Context, a string, b io.Reader) error {
	v, _ := io.ReadAll(b)
	f.actions = append(f.actions, a+":"+string(v))
	return nil
}
func (f *fakeAux) DebugAction(_ context.Context, a string) error {
	f.actions = append(f.actions, a)
	return nil
}
func controlFixture(t *testing.T) (http.Handler, *fakeAux, string) {
	t.Helper()
	dir := t.TempDir()
	writeFixtureIdentity(t, dir, "naux")
	id, e := prepareIdentity(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	p, _ := newPeerPolicy(target, "nselected")
	s := selfFixture("naux")
	s.AuthURL = "SECRET-AUTH-URL"
	s.Peer = map[key.NodePublic]*ipnstate.PeerStatus{{}: {ID: "nselected", Online: true, TailscaleIPs: []netip.Addr{netip.MustParseAddr(target)}}}
	f := &fakeAux{s: s}
	token := strings.Repeat("a", 64)
	return newControlHandler(f, p, token, id, controlInstance{Pid: 123, StartedUtc: "2026-12-02T00:00:00Z", SessionId: "fixture-session"}), f, token
}
func requestControl(h http.Handler, method, path, auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Authorization", auth)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestControlAuthenticationAndWhitelist(t *testing.T) {
	h, f, token := controlFixture(t)
	for _, c := range []struct {
		method, path, auth, body string
		code                     int
	}{{"GET", "/status", "", "", 401}, {"POST", "/ping", "Bearer wrong", "", 401}, {"GET", "/unknown", "Bearer " + token, "", 404}, {"GET", "/ping", "Bearer " + token, "", 405}, {"POST", "/status", "Bearer " + token, "", 405}, {"POST", "/prefer-hkg?region=1", "Bearer " + token, "", 400}, {"POST", "/ping", "Bearer " + token, `{"target":"1.1.1.1"}`, 400}, {"POST", "/localapi/v0/debug", "Bearer " + token, "", 404}} {
		w := requestControl(h, c.method, c.path, c.auth, c.body)
		if w.Code != c.code {
			t.Fatalf("%s got%d want%d", c.path, w.Code, c.code)
		}
	}
	if f.pings != 0 || len(f.actions) != 0 {
		t.Fatal("rejected request mutated backend")
	}
	r := httptest.NewRequest("GET", "http://127.0.0.1/status", nil)
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("nonloopback accepted")
	}
}
func TestControlAuxiliaryOnlyOperations(t *testing.T) {
	h, f, token := controlFixture(t)
	w := requestControl(h, "GET", "/status", "Bearer "+token, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "SECRET") || strings.Contains(w.Body.String(), "AuthURL") {
		t.Fatal("unsafe status")
	}
	w = requestControl(h, "POST", "/ping", "Bearer "+token, "")
	if w.Code != 200 || f.pings != 1 || f.target.String() != target || strings.Contains(w.Body.String(), "PRIVATE") {
		t.Fatal("ping isolation")
	}
	w = requestControl(h, "POST", "/prefer-hkg", "Bearer "+token, "")
	if w.Code != 200 || len(f.actions) != 2 || f.actions[0] != "force-prefer-derp:20" || f.actions[1] != "restun" || !strings.Contains(w.Body.String(), `"Confirmed":false`) {
		t.Fatal("wrong preference actions")
	}
}
func TestControlNeedsLoginAndIdentityMismatchBlockMutation(t *testing.T) {
	for _, mode := range []string{"NeedsLogin", "SelfMismatch", "TargetMismatch"} {
		t.Run(mode, func(t *testing.T) {
			h, f, token := controlFixture(t)
			switch mode {
			case "NeedsLogin":
				f.s.BackendState = "NeedsLogin"
			case "SelfMismatch":
				f.s.Self.ID = "nother"
			case "TargetMismatch":
				for _, p := range f.s.Peer {
					p.ID = "nother"
				}
			}
			w := requestControl(h, "POST", "/ping", "Bearer "+token, "")
			if w.Code < 400 || f.pings != 0 {
				t.Fatal("unverified ping allowed")
			}
			if mode != "TargetMismatch" {
				w = requestControl(h, "POST", "/prefer-hkg", "Bearer "+token, "")
				if w.Code < 400 || len(f.actions) != 0 {
					t.Fatal("unauthenticated preference allowed")
				}
			}
		})
	}
}

func TestControlRealLoopbackSocketAndResponseBinding(t *testing.T) {
	h, _, token := controlFixture(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(b), `"SessionId":"fixture-session"`) || !strings.Contains(string(b), `"Pid":123`) {
		t.Fatal("instance binding missing")
	}
	req, _ = http.NewRequest("POST", srv.URL+"/prefer-hkg", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://example.invalid")
	response, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("browser origin accepted")
	}
}
