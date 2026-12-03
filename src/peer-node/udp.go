package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

// UDP datagrams have no SOCKS credential field. Only a successfully authenticated
// TCP association creates this loopback relay; its source endpoint is pinned.
// A zero requested port uses RFC1928's first-valid-datagram learning. Other local
// processes with the same account remain outside the isolation boundary.
const maxUDPDatagram = 8192
const maxUDPPorts = 8

type udpLimits struct {
	associations chan struct{}
	idle         time.Duration
	meter        *trafficMeter
}

func newUDPLimits() *udpLimits {
	return &udpLimits{associations: make(chan struct{}, 64), idle: 30 * time.Second}
}

func parseUDPFrame(b []byte) (string, []byte, bool) {
	// Only numeric IPv4 is supported. This avoids DNS and address-rebinding paths.
	if len(b) < 10 || len(b) > maxUDPDatagram || b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 1 {
		return "", nil, false
	}
	address := net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[8:10]))))
	if !allowedTarget("udp", address) {
		return "", nil, false
	}
	return address, b[10:], true
}

func udpFrame(address string, payload []byte) ([]byte, bool) {
	h, p, e := net.SplitHostPort(address)
	ip := net.ParseIP(h).To4()
	n, e2 := strconv.Atoi(p)
	if e != nil || e2 != nil || ip == nil || n < 1 || n > 65535 || len(payload)+10 > maxUDPDatagram {
		return nil, false
	}
	b := make([]byte, 10+len(payload))
	b[3] = 1
	copy(b[4:8], ip)
	binary.BigEndian.PutUint16(b[8:10], uint16(n))
	copy(b[10:], payload)
	return b, true
}

func (limits *udpLimits) associate(parent context.Context, tcp net.Conn, requestedHost string, requestedPort int, dial targetDial) error {
	remote, ok := tcp.RemoteAddr().(*net.TCPAddr)
	if !ok || !remote.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return errors.New("association requires IPv4 loopback")
	}
	ip := net.ParseIP(requestedHost)
	if ip == nil || (!ip.Equal(net.IPv4zero) && !ip.Equal(remote.IP)) {
		return errors.New("association endpoint rejected")
	}
	select {
	case limits.associations <- struct{}{}:
	default:
		return errors.New("association limit")
	}
	defer func() { <-limits.associations }()
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return errors.New("association listen failed")
	}
	defer udp.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = udp.Close()
			_ = tcp.Close()
		case <-done:
		}
	}()
	// Closing (or writing unexpected bytes to) the authenticated TCP association
	// closes every UDP flow; no detached relay can outlive its control session.
	go func() { b := make([]byte, 1); _, _ = tcp.Read(b); cancel() }()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, e = tcp.Write(reply); e != nil {
		return e
	}
	_ = tcp.SetDeadline(time.Time{})
	var pinned *net.UDPAddr
	if requestedPort != 0 {
		pinned = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: requestedPort}
	}
	var mu sync.Mutex
	flows := map[string]net.Conn{}
	var readers sync.WaitGroup
	defer func() {
		cancel()
		mu.Lock()
		for _, c := range flows {
			_ = c.Close()
		}
		mu.Unlock()
		readers.Wait()
	}()
	// Read a complete UDP packet before applying our smaller policy bound.
	// Windows reports WSAEMSGSIZE on truncation, so cap+1 would close a valid association.
	buffer := make([]byte, 65535)
	var activityMu sync.Mutex
	touch := func() {
		activityMu.Lock()
		defer activityMu.Unlock()
		_ = udp.SetReadDeadline(time.Now().Add(limits.idle))
	}
	touch()
	for {
		n, from, err := udp.ReadFromUDP(buffer)
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		if !from.IP.Equal(remote.IP) || (pinned != nil && (!from.IP.Equal(pinned.IP) || from.Port != pinned.Port)) {
			continue
		}
		address, payload, valid := parseUDPFrame(buffer[:n])
		if !valid {
			continue
		}
		if pinned == nil {
			pinned = &net.UDPAddr{IP: append(net.IP(nil), from.IP...), Port: from.Port}
		}
		mu.Lock()
		up := flows[address]
		count := len(flows)
		mu.Unlock()
		if up == nil {
			if count >= maxUDPPorts {
				continue
			}
			bounded, stop := context.WithTimeout(ctx, 3*time.Second)
			up, err = dial(bounded, "udp", address)
			stop()
			if err != nil {
				continue
			}
			if ctx.Err() != nil {
				_ = up.Close()
				return nil
			}
			mu.Lock()
			flows[address] = up
			mu.Unlock()
			client := *pinned
			readers.Add(1)
			go func(address string, conn net.Conn) {
				defer readers.Done()
				defer conn.Close()
				defer func() {
					mu.Lock()
					if flows[address] == conn {
						delete(flows, address)
					}
					mu.Unlock()
				}()
				b := make([]byte, 65535)
				for {
					_ = conn.SetReadDeadline(time.Now().Add(limits.idle))
					n, er := conn.Read(b)
					limits.meter.add(false, true, n)
					if er != nil {
						return
					}
					if ctx.Err() != nil {
						return
					}
					packet, ok := udpFrame(address, b[:n])
					if !ok {
						continue
					}
					_ = udp.SetWriteDeadline(time.Now().Add(2 * time.Second))
					if _, er = udp.WriteToUDP(packet, &client); er != nil {
						return
					}
					touch()
				}
			}(address, up)
		}
		_ = up.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if n, writeError := up.Write(payload); writeError == nil {
			limits.meter.add(false, false, n)
			// An active one-way UDP stream must not be recycled merely because
			// its remote endpoint sends no response.
			_ = up.SetReadDeadline(time.Now().Add(limits.idle))
			touch()
		}
	}
}
