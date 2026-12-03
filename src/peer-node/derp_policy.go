package main

import (
	"context"
	"errors"
	"time"

	"tailscale.com/tailcfg"
)

const pairRelayRegion tailcfg.DERPRegionID = 20

// This policy belongs to this tsnet instance only. It never calls the native
// daemon or changes the tailnet's map. Its sole permitted peer currently uses
// HKG; keeping unrelated regions out prevents physical-network STUN results
// from silently moving the return path overseas while the proxy still works.
type pairRelayMapSource interface {
	CurrentDERPMap(context.Context) (*tailcfg.DERPMap, error)
}

type pairRelayMapSink interface {
	SetDERPMap(*tailcfg.DERPMap)
	ForceSetNearestDERP(tailcfg.DERPRegionID) tailcfg.DERPRegionID
}

type pairRelayPolicy struct {
	source  pairRelayMapSource
	sink    pairRelayMapSink
	cached  *tailcfg.DERPMap
	fetched time.Time
	refresh time.Time
}

func hkgOnlyMap(source *tailcfg.DERPMap) (*tailcfg.DERPMap, error) {
	if source == nil || source.Regions[pairRelayRegion] == nil {
		return nil, errors.New("PairRelayMapUnavailable")
	}
	r := source.Regions[pairRelayRegion]
	if r.RegionID != pairRelayRegion || r.RegionCode != "hkg" || len(r.Nodes) == 0 {
		return nil, errors.New("PairRelayMapUnavailable")
	}
	// Deep-copy the authenticated control map. Neither control's cached map nor
	// a previously published immutable map may be mutated by this helper.
	copyRegion := *r
	copyRegion.Nodes = make([]*tailcfg.DERPNode, len(r.Nodes))
	for i, n := range r.Nodes {
		if n == nil || n.RegionID != pairRelayRegion || n.HostName == "" {
			return nil, errors.New("PairRelayMapUnavailable")
		}
		copyNode := *n
		copyRegion.Nodes[i] = &copyNode
	}
	result := &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{pairRelayRegion: &copyRegion}}
	if source.HomeParams != nil {
		result.HomeParams = &tailcfg.DERPHomeParams{RegionScore: make(map[tailcfg.DERPRegionID]float64)}
		if score, ok := source.HomeParams.RegionScore[pairRelayRegion]; ok {
			result.HomeParams.RegionScore[pairRelayRegion] = score
		}
	}
	return result, nil
}

func (p *pairRelayPolicy) maintain(ctx context.Context, advertised string, now time.Time) error {
	if p.cached == nil || !now.Before(p.refresh) {
		fetchCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		full, err := p.source.CurrentDERPMap(fetchCtx)
		cancel()
		if err == nil {
			var restricted *tailcfg.DERPMap
			restricted, err = hkgOnlyMap(full)
			if err == nil {
				p.cached, p.fetched, p.refresh = restricted, now, now.Add(30*time.Second)
			}
		}
		if err != nil {
			p.refresh = now.Add(2 * time.Second)
			if p.cached == nil || now.Sub(p.fetched) > 2*time.Minute {
				return errors.New("PairRelayMapUnavailable")
			}
		}
	}
	// SetDERPMap is an equality-checked no-op for an unchanged map. Reapplying
	// also reconciles the backend publishing a fresh full map after reconnect.
	p.sink.SetDERPMap(p.cached)
	if advertised != "hkg" && p.sink.ForceSetNearestDERP(pairRelayRegion) != pairRelayRegion {
		return errors.New("PairRelayPreferenceUnavailable")
	}
	return nil
}
