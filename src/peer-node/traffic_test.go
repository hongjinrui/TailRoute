package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"strings"
	"sync"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"testing"
)

func probeHeader(token string) string {
	return "GET /stylesheets/main-style-0123456789abcdef.css HTTP/1.1\r\nHost: 100.64.0.20:8080\r\nConnection: close\r\nX-Route-Probe-Marker: " + token + "\r\n\r\n"
}
func TestProbeBytesSeparatedBeforeDownstreamBuffer(t *testing.T) {
	token := strings.Repeat("b", 64)
	m := &trafficMeter{marker: token}
	f := newFlowMeter(m, target, 8080)
	header := probeHeader(token)
	for i := 0; i < len(header); i += 7 {
		end := i + 7
		if end > len(header) {
			end = len(header)
		}
		f.sent([]byte(header[i:end]))
	}
	f.received(1048576) // Received upstream even if the application's socket has not read it.
	br, bt, pr, pt := m.snapshot()
	if br != 0 || bt != 0 || pr != 1048576 || pt != int64(len(header)) {
		t.Fatal("own response was mistaken for business")
	}
	user := newFlowMeter(m, target, 8080)
	user.sent([]byte("GET /projects HTTP/1.1\r\nHost: 100.64.0.20:8080\r\n\r\n"))
	user.received(400000)
	br, bt, pr, pt = m.snapshot()
	if br != 400000 || bt == 0 || pr != 1048576 || pt != int64(len(header)) {
		t.Fatal("business overlapped own accounting")
	}
	f.received(2097152)
	after, _, _, _ := m.snapshot()
	if after != br {
		t.Fatal("buffered probe data changed business counter")
	}
}
func TestProbeMarkerRequiresExactPublicRequest(t *testing.T) {
	token := strings.Repeat("a", 64)
	valid := probeHeader(token)
	cases := []string{strings.Replace(valid, token, strings.Repeat("c", 64), 1), strings.Replace(valid, "GET ", "POST ", 1), strings.Replace(valid, "/stylesheets/main-style-0123456789abcdef.css", "/projects", 1), strings.Replace(valid, "100.64.0.20:8080", "example.test", 1), strings.Replace(valid, "Connection: close\r\n", "", 1), strings.Replace(valid, "\r\n\r\n", "\r\nContent-Length: 1\r\n\r\n", 1), strings.Replace(valid, "\r\n\r\n", "\r\nX-Route-Probe-Marker: "+token+"\r\n\r\n", 1), strings.Replace(valid, ".css HTTP", ".css?x=1 HTTP", 1)}
	for i, header := range cases {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			m := &trafficMeter{marker: token}
			f := newFlowMeter(m, target, 8080)
			f.sent([]byte(header))
			f.received(16384)
			f.finish()
			br, bt, pr, pt := m.snapshot()
			if br != 16384 || bt != int64(len(header)) || pr != 0 || pt != 0 {
				t.Fatal("nonprobe traffic was hidden")
			}
		})
	}
}
func TestMeterDoesNotDelayOrChangeBusinessBytes(t *testing.T) {
	m := &trafficMeter{marker: strings.Repeat("a", 64)}
	f := newFlowMeter(m, target, 8080)
	data := []byte("G\x00binary protocol\x01\x02")
	var out bytes.Buffer
	if _, err := io.Copy(&out, &meteredReader{Reader: bytes.NewReader(data), flow: f, outgoing: true}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("business bytes changed")
	}
	f.received(123)
	f.finish()
	rx, tx, pr, pt := m.snapshot()
	if rx != 123 || tx != int64(len(data)) || pr != 0 || pt != 0 {
		t.Fatal("business bytes missing")
	}
}
func TestMeterBoundsUnknownHeadersAndFlushesClose(t *testing.T) {
	for _, value := range []string{"G", "GET " + strings.Repeat("x", 20000)} {
		m := &trafficMeter{marker: strings.Repeat("a", 64)}
		f := newFlowMeter(m, target, 8080)
		f.sent([]byte(value))
		if len(f.first) > 8192 {
			t.Fatal("unbounded header memory")
		}
		f.finish()
		_, tx, _, _ := m.snapshot()
		if tx != int64(len(value)) {
			t.Fatal("undecided bytes lost")
		}
	}
	m := &trafficMeter{marker: strings.Repeat("a", 64)}
	f := newFlowMeter(m, target, 8080)
	f.sent([]byte("GE"))
	f.received(1)
	f.sent([]byte(probeHeader(m.marker)))
	rx, _, pr, _ := m.snapshot()
	if rx != 1 || pr != 0 {
		t.Fatal("late marker relabeled prior business")
	}
}
func TestMeterConcurrentCountersAndSaturation(t *testing.T) {
	m := &trafficMeter{}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.add(false, true, 10)
				m.add(true, false, 5)
			}
		}()
	}
	wg.Wait()
	br, _, _, pt := m.snapshot()
	if br != 20000 || pt != 10000 {
		t.Fatal("lost concurrent bytes")
	}
	m.businessRx = math.MaxInt64 - 1
	m.add(false, true, 2)
	br, _, _, _ = m.snapshot()
	if br != math.MaxInt64 {
		t.Fatal("counter wrapped")
	}
}
func TestControlMeterZerosAndCredentialsRemainPrivate(t *testing.T) {
	dir := t.TempDir()
	writeFixtureIdentity(t, dir, "naux")
	id, err := prepareIdentity(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := newPeerPolicy(target, "nselected")
	s := selfFixture("naux")
	s.Peer = map[key.NodePublic]*ipnstate.PeerStatus{{}: {ID: "nselected", Online: true, TailscaleIPs: []netip.Addr{netip.MustParseAddr(target)}}}
	token := strings.Repeat("a", 64)
	marker := strings.Repeat("b", 64)
	m := &trafficMeter{marker: marker}
	h := newControlHandler(&fakeAux{s: s}, policy, token, id, controlInstance{Pid: 123, StartedUtc: "2026-12-02T00:00:00Z", SessionId: "fixture"}, m)
	w := requestControl(h, "GET", "/status", "Bearer "+token, "")
	if w.Code != 200 {
		t.Fatal("status rejected")
	}
	var v map[string]any
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal("bad response")
	}
	for _, field := range []string{"BusinessRxBytes", "BusinessTxBytes", "ProbeRxBytes", "ProbeTxBytes"} {
		if n, ok := v[field].(float64); !ok || n != 0 {
			t.Fatal("zero counter was unknown")
		}
	}
	if v["ApplicationMeterSchema"] != float64(1) || strings.Contains(w.Body.String(), marker) || strings.Contains(w.Body.String(), token) {
		t.Fatal("meter schema or credential disclosure")
	}
}
