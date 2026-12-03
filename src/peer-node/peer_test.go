package main

import (
	"net/netip"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"testing"
)

func TestStablePeerIdentityGate(t *testing.T) {
	p, e := newPeerPolicy(target, "nfixture")
	if e != nil || p.verified.Load() {
		t.Fatal("binding should start closed")
	}
	s := &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NodePublic{}: {ID: tailcfg.StableNodeID("nfixture"), Online: true, TailscaleIPs: []netip.Addr{netip.MustParseAddr(target)}}}}
	p.update(s)
	if !p.verified.Load() {
		t.Fatal("matching ID+IP not accepted")
	}
	for _, peer := range s.Peer {
		peer.ID = "nother"
	}
	p.update(s)
	if p.verified.Load() {
		t.Fatal("same IP different node accepted")
	}
	for _, peer := range s.Peer {
		peer.ID = "nfixture"
		peer.TailscaleIPs = []netip.Addr{netip.MustParseAddr("100.64.0.77")}
	}
	p.update(s)
	if p.verified.Load() {
		t.Fatal("same node wrong IP accepted")
	}
	p.update(nil)
	if p.verified.Load() {
		t.Fatal("unknown binding accepted")
	}
	q, _ := newPeerPolicy(target, "")
	q.update(s)
	if q.verified.Load() {
		t.Fatal("unconfigured identity accepted")
	}
	if _, e = newPeerPolicy("1.1.1.1", "nfixture"); e == nil {
		t.Fatal("public target accepted")
	}
}
