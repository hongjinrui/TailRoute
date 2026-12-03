package main

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func fixture(t *testing.T) (net.Conn, *atomic.Int32) {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	calls := &atomic.Int32{}
	go serveSOCKS(ctx, ln, "correct-test-token", func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		a, b := net.Pipe()
		go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
		return a, nil
	})
	c, e := net.Dial("tcp", ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	t.Cleanup(func() { _ = c.Close(); cancel(); _ = ln.Close() })
	return c, calls
}
func authenticate(t *testing.T, c net.Conn, password string) byte {
	t.Helper()
	_, _ = c.Write([]byte{5, 1, 2})
	b := make([]byte, 2)
	if _, e := io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	if b[1] != 2 {
		t.Fatal("password method missing")
	}
	p := append([]byte{1, 4}, []byte("pair")...)
	p = append(p, byte(len(password)))
	p = append(p, []byte(password)...)
	_, _ = c.Write(p)
	if _, e := io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	return b[1]
}
func TestSocksRejectMissingAuthentication(t *testing.T) {
	c, calls := fixture(t)
	_, _ = c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	_, e := io.ReadFull(c, b)
	if e != nil || b[1] != 255 || calls.Load() != 0 {
		t.Fatal("no-auth incorrectly accepted")
	}
}
func TestSocksRejectWrongToken(t *testing.T) {
	c, calls := fixture(t)
	if authenticate(t, c, "wrong-token") == 0 || calls.Load() != 0 {
		t.Fatal("wrong token accepted")
	}
}
func TestSocksRejectBind(t *testing.T) {
	c, calls := fixture(t)
	if authenticate(t, c, "correct-test-token") != 0 {
		t.Fatal("auth failed")
	}
	_, _ = c.Write([]byte{5, 2, 0, 1})
	b := make([]byte, 10)
	if _, e := io.ReadFull(c, b); e != nil || b[1] != 7 || calls.Load() != 0 {
		t.Fatal("BIND was not rejected before dial")
	}
}
func TestSocksDestinationIsolation(t *testing.T) {
	for _, ip := range [][]byte{{100, 64, 0, 77}, {1, 1, 1, 1}, {127, 0, 0, 1}, {100, 112, 174, 103}} {
		t.Run(net.IP(ip).String(), func(t *testing.T) {
			c, calls := fixture(t)
			if authenticate(t, c, "correct-test-token") != 0 {
				t.Fatal("auth failed")
			}
			req := append([]byte{5, 1, 0, 1}, ip...)
			req = append(req, 0x1f, 0x90)
			_, _ = c.Write(req)
			b := make([]byte, 10)
			if _, e := io.ReadFull(c, b); e != nil {
				t.Fatal(e)
			}
			allowed := net.IP(ip).String() == target
			if !allowed {
				if b[1] != 2 || calls.Load() != 0 {
					t.Fatal("foreign target reached dialer")
				}
				return
			}
			if b[1] != 0 || calls.Load() != 1 {
				t.Fatal("selected target failed")
			}
			_, _ = c.Write([]byte("echo"))
			b = make([]byte, 4)
			if _, e := io.ReadFull(c, b); e != nil || string(b) != "echo" {
				t.Fatal("TCP forwarding failed")
			}
		})
	}
}
