package main

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"tailscale.com/ipn/ipnstate"
)

type peerPolicy struct {
	ip       netip.Addr
	nodeID   string
	verified atomic.Bool
}

func newPeerPolicy(ip, nodeID string) (*peerPolicy, error) {
	a, e := netip.ParseAddr(ip)
	if e != nil || !a.Is4() || !netip.MustParsePrefix("100.64.0.0/10").Contains(a) || len(nodeID) > 128 || strings.ContainsAny(nodeID, "\r\n\x00") {
		return nil, errors.New("invalid peer binding")
	}
	return &peerPolicy{ip: a, nodeID: nodeID}, nil
}
func (p *peerPolicy) update(s *ipnstate.Status) {
	ok := false
	if s != nil && s.BackendState == "Running" && p.nodeID != "" {
		for _, peer := range s.Peer {
			if peer == nil || string(peer.ID) != p.nodeID || !peer.Online {
				continue
			}
			for _, ip := range peer.TailscaleIPs {
				if ip == p.ip {
					ok = true
				}
			}
		}
	}
	p.verified.Store(ok)
}

type peerBoundConn struct {
	net.Conn
	policy   *peerPolicy
	identity *identityGuard
}

func (c *peerBoundConn) Read(b []byte) (int, error) {
	if !c.policy.verified.Load() || (c.identity != nil && !c.identity.ready.Load()) {
		_ = c.Conn.Close()
		return 0, errors.New("peer binding unavailable")
	}
	n, e := c.Conn.Read(b)
	if !c.policy.verified.Load() || (c.identity != nil && !c.identity.ready.Load()) {
		_ = c.Conn.Close()
		return 0, errors.New("peer binding unavailable")
	}
	return n, e
}
func (c *peerBoundConn) Write(b []byte) (int, error) {
	if !c.policy.verified.Load() || (c.identity != nil && !c.identity.ready.Load()) {
		_ = c.Conn.Close()
		return 0, errors.New("peer binding unavailable")
	}
	return c.Conn.Write(b)
}
