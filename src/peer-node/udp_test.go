package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type countedUDPConn struct {
	net.Conn
	active *atomic.Int32
	closed atomic.Bool
}

func (c *countedUDPConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.active.Add(-1)
	}
	return c.Conn.Close()
}

type udpFixture struct {
	address       string
	cancel        context.CancelFunc
	calls, active *atomic.Int32
	limits        *udpLimits
}

func makeUDPFixture(t *testing.T, idle time.Duration) *udpFixture {
	return makeUDPFixtureMode(t, idle, true)
}
func makeUDPFixtureMode(t *testing.T, idle time.Duration, reply bool) *udpFixture {
	t.Helper()
	echo, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			if reply {
				_, _ = echo.WriteToUDP(b[:n], a)
			}
		}
	}()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &udpFixture{ln.Addr().String(), cancel, &atomic.Int32{}, &atomic.Int32{}, newUDPLimits()}
	f.limits.idle = idle
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" || !allowedTarget(network, address) {
			t.Error("unguarded target reached UDP dial")
		}
		f.calls.Add(1)
		c, e := net.DialUDP("udp4", nil, echo.LocalAddr().(*net.UDPAddr))
		if e != nil {
			return nil, e
		}
		f.active.Add(1)
		return &countedUDPConn{Conn: c, active: f.active}, nil
	}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() { _ = handleSOCKS(ctx, c, "correct-test-token", dial, f.limits) }()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		_ = echo.Close()
		deadline := time.Now().Add(time.Second)
		for (len(f.limits.associations) > 0 || f.active.Load() != 0) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if len(f.limits.associations) != 0 || f.active.Load() != 0 {
			t.Error("association/socket leaked")
		}
	})
	return f
}
func (f *udpFixture) associate(t *testing.T, sourcePort int) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, e := net.Dial("tcp", f.address)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if authenticate(t, c, "correct-test-token") != 0 {
		t.Fatal("auth")
	}
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, byte(sourcePort >> 8), byte(sourcePort)}
	_, _ = c.Write(req)
	b := make([]byte, 10)
	if _, e = io.ReadFull(c, b); e != nil || b[1] != 0 {
		t.Fatalf("associate failed %v", e)
	}
	_ = c.SetDeadline(time.Time{})
	return c, &net.UDPAddr{IP: net.IP(b[4:8]), Port: int(binary.BigEndian.Uint16(b[8:10]))}
}
func localUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func exchangeUDP(t *testing.T, c *net.UDPConn, relay *net.UDPAddr, port int) {
	t.Helper()
	p, ok := udpFrame(net.JoinHostPort(target, strconv.Itoa(port)), []byte("udp-echo"))
	if !ok {
		t.Fatal("frame")
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := c.WriteToUDP(p, relay); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 1024)
	n, _, e := c.ReadFromUDP(b)
	if e != nil {
		t.Fatal(e)
	}
	a, data, ok := parseUDPFrame(b[:n])
	if !ok || a != net.JoinHostPort(target, strconv.Itoa(port)) || string(data) != "udp-echo" {
		t.Fatal("wrong UDP response")
	}
}
func TestUDPAuthenticatedForwardingAndSourcePin(t *testing.T) {
	f := makeUDPFixture(t, 2*time.Second)
	tcp, relay := f.associate(t, 0)
	client := localUDP(t)
	exchangeUDP(t, client, relay, 7777)
	attacker := localUDP(t)
	packet, _ := udpFrame(target+":7778", []byte("forged"))
	_, _ = attacker.WriteToUDP(packet, relay)
	_ = attacker.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	b := make([]byte, 99)
	if _, _, e := attacker.ReadFromUDP(b); e == nil {
		t.Fatal("wrong source endpoint received response")
	}
	if f.calls.Load() != 1 {
		t.Fatal("wrong source reached dial")
	}
	_ = tcp.Close()
	deadline := time.Now().Add(time.Second)
	for f.active.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.active.Load() != 0 {
		t.Fatal("TCP EOF did not close UDP")
	}
}
func TestUDPRejectsMalformedForeignAndOversizedBeforePin(t *testing.T) {
	f := makeUDPFixture(t, 2*time.Second)
	_, relay := f.associate(t, 0)
	bad := localUDP(t)
	good := localUDP(t)
	valid, _ := udpFrame(target+":8000", []byte("x"))
	foreign := append([]byte(nil), valid...)
	copy(foreign[4:8], []byte{100, 64, 0, 77})
	frag := append([]byte(nil), valid...)
	frag[2] = 1
	reserved := append([]byte(nil), valid...)
	reserved[0] = 1
	domain := append([]byte(nil), valid...)
	domain[3] = 3
	zeroPort := append([]byte(nil), valid...)
	zeroPort[8] = 0
	zeroPort[9] = 0
	large := append(append([]byte(nil), valid[:10]...), make([]byte, maxUDPDatagram)...)
	for _, p := range [][]byte{foreign, frag, reserved, domain, zeroPort, large, {0, 0, 0}} {
		_, _ = bad.WriteToUDP(p, relay)
	}
	time.Sleep(30 * time.Millisecond)
	if f.calls.Load() != 0 {
		t.Fatal("invalid packet reached dial")
	}
	exchangeUDP(t, good, relay, 8000)
	if f.calls.Load() != 1 {
		t.Fatal("invalid packet stole pin")
	}
}
func TestUDPExplicitEndpointAndPortLimit(t *testing.T) {
	f := makeUDPFixture(t, 2*time.Second)
	client := localUDP(t)
	_, relay := f.associate(t, client.LocalAddr().(*net.UDPAddr).Port)
	other := localUDP(t)
	p, _ := udpFrame(target+":1", []byte("bad-source"))
	_, _ = other.WriteToUDP(p, relay)
	for n := 0; n < maxUDPPorts; n++ {
		exchangeUDP(t, client, relay, 9000+n)
	}
	p, _ = udpFrame(target+":9999", []byte("limit"))
	_, _ = client.WriteToUDP(p, relay)
	_ = client.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	b := make([]byte, 50)
	if _, _, e := client.ReadFromUDP(b); e == nil {
		t.Fatal("ninth port accepted")
	}
	if f.calls.Load() != maxUDPPorts {
		t.Fatal("port limit failed")
	}
}
func TestUDPIdleAndParentCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(strconv.FormatBool(cancelled), func(t *testing.T) {
			f := makeUDPFixture(t, 100*time.Millisecond)
			tcp, relay := f.associate(t, 0)
			exchangeUDP(t, localUDP(t), relay, 10000)
			if cancelled {
				f.cancel()
			}
			_ = tcp.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 1)
			if _, e := tcp.Read(b); e == nil {
				t.Fatal("control session remained open")
			}
			deadline := time.Now().Add(time.Second)
			for f.active.Load() > 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if f.active.Load() != 0 {
				t.Fatal("UDP flow not closed")
			}
		})
	}
}
func TestUDPAssociationLimitAndWrongToken(t *testing.T) {
	f := makeUDPFixture(t, time.Second)
	for i := 0; i < 64; i++ {
		f.limits.associations <- struct{}{}
	}
	defer func() {
		for i := 0; i < 64; i++ {
			<-f.limits.associations
		}
	}()
	c, e := net.Dial("tcp", f.address)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if authenticate(t, c, "correct-test-token") != 0 {
		t.Fatal("auth")
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	b := make([]byte, 10)
	if _, e = io.ReadFull(c, b); e == nil {
		t.Fatal("65th association accepted")
	}
	if f.calls.Load() != 0 {
		t.Fatal("limited association dialed")
	}
	wrong, e := net.Dial("tcp", f.address)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Close()
	_ = wrong.SetDeadline(time.Now().Add(time.Second))
	if authenticate(t, wrong, "forged-token") == 0 {
		t.Fatal("wrong token accepted")
	}
}

func TestUDPUnidirectionalActivityRetainsFlow(t *testing.T) {
	f := makeUDPFixtureMode(t, 300*time.Millisecond, false)
	_, relay := f.associate(t, 0)
	client := localUDP(t)
	packet, _ := udpFrame(target+":11000", []byte("one-way"))
	for i := 0; i < 9; i++ {
		if _, e := client.WriteToUDP(packet, relay); e != nil {
			t.Fatal(e)
		}
		time.Sleep(70 * time.Millisecond)
	}
	if f.calls.Load() != 1 || f.active.Load() != 1 {
		t.Fatal("active one-way UDP flow was recycled")
	}
	deadline := time.Now().Add(time.Second)
	for f.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.active.Load() != 0 {
		t.Fatal("idle one-way flow did not expire")
	}
}
