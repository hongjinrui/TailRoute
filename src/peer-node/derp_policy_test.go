package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

func relayMapFixture() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		20: {RegionID: 20, RegionCode: "hkg", Nodes: []*tailcfg.DERPNode{{Name: "20a", RegionID: 20, HostName: "derp20a.tailscale.com"}}},
		2:  {RegionID: 2, RegionCode: "lax"},
	}, HomeParams: &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{20: 1.1, 2: 0.9}}}
}

func TestHKGMapIsIndependent(t *testing.T) {
	source := relayMapFixture()
	got, err := hkgOnlyMap(source)
	if err != nil || len(got.Regions) != 1 || !got.OmitDefaultRegions || len(got.HomeParams.RegionScore) != 1 {
		t.Fatalf("unexpected map: %v %v", got, err)
	}
	got.Regions[20].Nodes[0].HostName = "changed"
	got.HomeParams.RegionScore[20] = 4
	delete(got.Regions, 20)
	if len(source.Regions) != 2 || source.OmitDefaultRegions || source.Regions[20].Nodes[0].HostName != "derp20a.tailscale.com" || source.HomeParams.RegionScore[20] != 1.1 {
		t.Fatal("shared authenticated map was modified")
	}
}

func TestHKGMapRejectsMissingOrMismatchedDefinitions(t *testing.T) {
	for _, change := range []func(*tailcfg.DERPMap){
		func(m *tailcfg.DERPMap) { delete(m.Regions, 20) },
		func(m *tailcfg.DERPMap) { m.Regions[20].RegionID = 2 },
		func(m *tailcfg.DERPMap) { m.Regions[20].RegionCode = "lax" },
		func(m *tailcfg.DERPMap) { m.Regions[20].Nodes = nil },
		func(m *tailcfg.DERPMap) { m.Regions[20].Nodes[0] = nil },
		func(m *tailcfg.DERPMap) { m.Regions[20].Nodes[0].RegionID = 2 },
		func(m *tailcfg.DERPMap) { m.Regions[20].Nodes[0].HostName = "" },
	} {
		m := relayMapFixture()
		change(m)
		if _, err := hkgOnlyMap(m); err == nil {
			t.Fatal("unusable relay definition accepted")
		}
	}
	if _, err := hkgOnlyMap(nil); err == nil {
		t.Fatal("nil map accepted")
	}
}

type relayMapFake struct {
	data                  *tailcfg.DERPMap
	err                   error
	fetches, sets, forces int
	region                tailcfg.DERPRegionID
	last                  *tailcfg.DERPMap
}

func (f *relayMapFake) CurrentDERPMap(context.Context) (*tailcfg.DERPMap, error) {
	f.fetches++
	return f.data, f.err
}
func (f *relayMapFake) SetDERPMap(m *tailcfg.DERPMap) { f.sets++; f.last = m }
func (f *relayMapFake) ForceSetNearestDERP(r tailcfg.DERPRegionID) tailcfg.DERPRegionID {
	f.forces++
	f.region = r
	return r
}

func TestRelayPolicyReconcilesOnlyOwnMap(t *testing.T) {
	f := &relayMapFake{data: relayMapFixture()}
	p := &pairRelayPolicy{source: f, sink: f}
	now := time.Now()
	if err := p.maintain(context.Background(), "lax", now); err != nil {
		t.Fatal(err)
	}
	if f.fetches != 1 || f.sets != 1 || f.forces != 1 || f.region != 20 || len(f.last.Regions) != 1 {
		t.Fatal("wrong relay policy")
	}
	first := f.last
	if err := p.maintain(context.Background(), "hkg", now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if f.fetches != 1 || f.sets != 2 || f.forces != 1 || f.last != first {
		t.Fatal("unchanged map was refreshed or forced")
	}
	f.data.Regions[20].Nodes[0].HostName = "derp20b.tailscale.com"
	if err := p.maintain(context.Background(), "hkg", now.Add(31*time.Second)); err != nil {
		t.Fatal(err)
	}
	if f.fetches != 2 || f.last == first || f.last.Regions[20].Nodes[0].HostName != "derp20b.tailscale.com" || first.Regions[20].Nodes[0].HostName != "derp20a.tailscale.com" {
		t.Fatal("updated definition not reconciled immutably")
	}
}

func TestRelayPolicyBoundsStaleCache(t *testing.T) {
	f := &relayMapFake{data: relayMapFixture()}
	p := &pairRelayPolicy{source: f, sink: f}
	now := time.Now()
	if err := p.maintain(context.Background(), "hkg", now); err != nil {
		t.Fatal(err)
	}
	f.err = errors.New("not available")
	if err := p.maintain(context.Background(), "hkg", now.Add(time.Minute)); err != nil {
		t.Fatal("brief local API outage lost authenticated cache")
	}
	sets := f.sets
	if err := p.maintain(context.Background(), "hkg", now.Add(121*time.Second)); err == nil || f.sets != sets {
		t.Fatal("expired cache accepted")
	}
	f.err = nil
	if err := p.maintain(context.Background(), "lax", now.Add(124*time.Second)); err != nil {
		t.Fatal("fresh source did not recover")
	}
}
