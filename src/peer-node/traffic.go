package main

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// These are application stream bytes, before any downstream receive buffers.
// The per-process random marker only classifies our public HTTP probes. It is
// separate from every SOCKS/control credential and grants no network access.
type trafficMeter struct {
	mu                                       sync.Mutex
	marker                                   string
	businessRx, businessTx, probeRx, probeTx int64
}

func (m *trafficMeter) add(probe, rx bool, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var p *int64
	if probe {
		if rx {
			p = &m.probeRx
		} else {
			p = &m.probeTx
		}
	} else {
		if rx {
			p = &m.businessRx
		} else {
			p = &m.businessTx
		}
	}
	if int64(n) > math.MaxInt64-*p {
		*p = math.MaxInt64
	} else {
		*p += int64(n)
	}
}
func (m *trafficMeter) snapshot() (int64, int64, int64, int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.businessRx, m.businessTx, m.probeRx, m.probeTx
}

var publicProbePath = regexp.MustCompile(`^/stylesheets/main-style-[a-f0-9]{16,64}\.css$`)

func validMeterProbe(header []byte, token string) bool {
	if len(token) != 64 {
		return false
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
	if err != nil {
		return false
	}
	if r.Body != nil {
		defer r.Body.Close()
	}
	if (r.Method != "GET" && r.Method != "HEAD") || r.Host != net.JoinHostPort(permitted.String(), strconv.Itoa(probePort)) || r.URL.RawQuery != "" || r.URL.IsAbs() || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !r.Close {
		return false
	}
	if r.RequestURI != probePath && r.RequestURI != "/login" && !publicProbePath.MatchString(r.RequestURI) {
		return false
	}
	values := r.Header.Values("X-Route-Probe-Marker")
	return len(values) == 1 && subtle.ConstantTimeCompare([]byte(values[0]), []byte(token)) == 1
}

type flowMeter struct {
	mu      sync.Mutex
	meter   *trafficMeter
	kind    uint8 // 0: first header undecided, 1: ordinary business, 2: own probe
	first   []byte
	pending int
}

func newFlowMeter(m *trafficMeter, host string, port int) *flowMeter {
	f := &flowMeter{meter: m}
	if m == nil || len(m.marker) != 64 || host != permitted.String() || port != probePort {
		f.kind = 1
	}
	return f
}
func (f *flowMeter) decide(kind uint8) {
	f.kind = kind
	f.meter.add(kind == 2, false, f.pending)
	f.pending = 0
	f.first = nil
}
func (f *flowMeter) sent(b []byte) {
	if f.meter == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kind != 0 {
		f.meter.add(f.kind == 2, false, len(b))
		return
	}
	f.pending += len(b)
	n := 8192 - len(f.first)
	if n > len(b) {
		n = len(b)
	}
	f.first = append(f.first, b[:n]...)
	s := string(f.first)
	if !(strings.HasPrefix("GET ", s) || strings.HasPrefix("HEAD ", s) || strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "HEAD ")) {
		f.decide(1)
		return
	}
	if end := bytes.Index(f.first, []byte("\r\n\r\n")); end >= 0 {
		if validMeterProbe(f.first[:end+4], f.meter.marker) {
			f.decide(2)
		} else {
			f.decide(1)
		}
	} else if len(f.first) >= 8192 {
		f.decide(1)
	}
}
func (f *flowMeter) received(n int) {
	if f.meter == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kind == 0 {
		f.decide(1)
	}
	f.meter.add(f.kind == 2, true, n)
}
func (f *flowMeter) finish() {
	if f.meter == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kind == 0 {
		f.decide(1)
	}
}

type meteredReader struct {
	io.Reader
	flow     *flowMeter
	outgoing bool
}

func (r *meteredReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 {
		if r.outgoing {
			r.flow.sent(b[:n])
		} else {
			r.flow.received(n)
		}
	}
	return n, err
}
