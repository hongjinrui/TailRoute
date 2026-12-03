package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

type targetDial func(context.Context, string, string) (net.Conn, error)

func serveSOCKS(ctx context.Context, ln net.Listener, token string, dial targetDial, meters ...*trafficMeter) {
	slots := make(chan struct{}, 128)
	limits := newUDPLimits()
	var meter *trafficMeter
	if len(meters) > 0 {
		meter = meters[0]
		limits.meter = meter
	}
	for {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); _ = handleSOCKS(ctx, c, token, dial, limits, meter) }()
		default:
			_ = c.Close()
		}
	}
}
func handleSOCKS(ctx context.Context, c net.Conn, token string, dial targetDial, limits *udpLimits, meters ...*trafficMeter) error {
	defer c.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	two := make([]byte, 2)
	if _, e := io.ReadFull(c, two); e != nil {
		return e
	}
	if two[0] != 5 || two[1] == 0 {
		return errors.New("invalid greeting")
	}
	methods := make([]byte, int(two[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return e
	}
	hasAuth := false
	for _, m := range methods {
		if m == 2 {
			hasAuth = true
		}
	}
	if !hasAuth {
		_, _ = c.Write([]byte{5, 255})
		return errors.New("authentication required")
	}
	if _, e := c.Write([]byte{5, 2}); e != nil {
		return e
	}
	if _, e := io.ReadFull(c, two); e != nil {
		return e
	}
	if two[0] != 1 || two[1] == 0 {
		return errors.New("invalid authentication")
	}
	user := make([]byte, int(two[1]))
	if _, e := io.ReadFull(c, user); e != nil {
		return e
	}
	one := make([]byte, 1)
	if _, e := io.ReadFull(c, one); e != nil {
		return e
	}
	pass := make([]byte, int(one[0]))
	if _, e := io.ReadFull(c, pass); e != nil {
		return e
	}
	goodUser := subtle.ConstantTimeCompare(user, []byte("pair"))
	goodPass := subtle.ConstantTimeCompare(pass, []byte(token))
	if goodUser != 1 || goodPass != 1 {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("authentication rejected")
	}
	if _, e := c.Write([]byte{1, 0}); e != nil {
		return e
	}
	h := make([]byte, 4)
	if _, e := io.ReadFull(c, h); e != nil {
		return e
	}
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	// BIND is unsupported. UDP uses a separate authenticated association.
	if h[0] != 5 || h[2] != 0 || (h[1] != 1 && h[1] != 3) {
		reply(7)
		return errors.New("unsupported SOCKS command")
	}
	var host string
	switch h[3] {
	case 1:
		b := make([]byte, 4)
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		host = net.IP(b).String()
	case 3:
		if _, e := io.ReadFull(c, one); e != nil {
			return e
		}
		b := make([]byte, int(one[0]))
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		reply(8)
		return errors.New("IPv6 not implemented in this proof")
	default:
		reply(8)
		return errors.New("unsupported address family")
	}
	if _, e := io.ReadFull(c, two); e != nil {
		return e
	}
	port := int(binary.BigEndian.Uint16(two))
	if h[1] == 3 {
		return limits.associate(ctx, c, host, port, dial)
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	if !allowedTarget("tcp", address) {
		reply(2)
		return errors.New("target rejected")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	up, e := dial(bounded, "tcp", address)
	cancel()
	if e != nil {
		reply(5)
		return errors.New("independent target unavailable")
	}
	defer up.Close()
	reply(0)
	_ = c.SetDeadline(time.Time{})
	var meter *trafficMeter
	if len(meters) > 0 {
		meter = meters[0]
	}
	flow := newFlowMeter(meter, host, port)
	defer flow.finish()
	copied := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, &meteredReader{Reader: c, flow: flow, outgoing: true})
		copied <- struct{}{}
	}()
	go func() { _, _ = io.Copy(c, &meteredReader{Reader: up, flow: flow}); copied <- struct{}{} }()
	select {
	case <-ctx.Done():
	case <-copied:
	}
	return nil
}
