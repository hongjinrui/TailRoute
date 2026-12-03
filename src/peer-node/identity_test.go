package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

func writeFixtureIdentity(t *testing.T, dir, id string) {
	t.Helper()
	if e := os.MkdirAll(filepath.Join(dir, "tsnet-state"), 0700); e != nil {
		t.Fatal(e)
	}
	machine := key.NewMachine()
	m, _ := machine.MarshalText()
	prefs := ipn.Prefs{Persist: &persist.Persist{NodeID: tailcfg.StableNodeID(id), PrivateNodeKey: key.NewNode()}}
	p, _ := json.Marshal(prefs)
	profiles, _ := json.Marshal(map[ipn.ProfileID]*ipn.LoginProfile{"fixture": {ID: "fixture", Key: "profile-fixture", NodeID: tailcfg.StableNodeID(id)}})
	b, _ := json.Marshal(map[string][]byte{"_machinekey": m, "_current-profile": []byte("profile-fixture"), "profile-fixture": p, "_profiles": profiles})
	if e := os.WriteFile(filepath.Join(dir, "tsnet-state", "tailscaled.state"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func selfFixture(id string) *ipnstate.Status {
	return &ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{ID: tailcfg.StableNodeID(id), Online: true, Relay: "hkg"}}
}
func TestIdentityEnrollmentAndRotation(t *testing.T) {
	dir := t.TempDir()
	writeFixtureIdentity(t, dir, "naux")
	if _, e := prepareIdentity(dir, false); e == nil {
		t.Fatal("implicit enrollment allowed")
	}
	g, e := prepareIdentity(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	if g.ready.Load() {
		t.Fatal("unverified ready")
	}
	if e = g.observe(selfFixture("naux")); e != nil || !g.ready.Load() {
		t.Fatal("anchor failed", e)
	}
	writeFixtureIdentity(t, dir, "naux")
	next, e := prepareIdentity(dir, false)
	if e != nil {
		t.Fatal("legitimate key rotation rejected", e)
	}
	if e = next.observe(selfFixture("naux")); e != nil {
		t.Fatal(e)
	}
	if e = next.observe(selfFixture("nother")); e == nil || next.ready.Load() {
		t.Fatal("self mismatch allowed")
	}
}
func TestIdentityMissingCorruptStateFailClosed(t *testing.T) {
	for _, kind := range []string{"missing", "empty", "invalid", "profile-replaced"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			writeFixtureIdentity(t, dir, "naux")
			g, _ := prepareIdentity(dir, true)
			if e := g.observe(selfFixture("naux")); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "tsnet-state", "tailscaled.state")
			switch kind {
			case "missing":
				_ = os.Remove(path)
			case "empty":
				_ = os.WriteFile(path, nil, 0600)
			case "invalid":
				_ = os.WriteFile(path, []byte("not JSON"), 0600)
			case "profile-replaced":
				writeFixtureIdentity(t, dir, "nreplacement")
			}
			if _, e := prepareIdentity(dir, false); e == nil {
				t.Fatal("invalid state would bootstrap")
			}
			if _, e := prepareIdentity(dir, true); e == nil {
				t.Fatal("enroll bypassed established anchor")
			}
		})
	}
}
func TestEnrollmentMarkerPreventsMissingStateRecreation(t *testing.T) {
	dir := t.TempDir()
	if _, e := prepareIdentity(dir, true); e != nil {
		t.Fatal(e)
	}
	if _, e := prepareIdentity(dir, true); e == nil {
		t.Fatal("missing initialized state recreated")
	}
}
func TestLifetimeBoundary(t *testing.T) {
	for _, c := range []struct {
		path    string
		seconds int
		valid   bool
	}{{productionStateDir, 0, true}, {productionStateDir, 900, true}, {`C:\work\tailroute-client`, 0, false}, {`C:\work\tailroute-client`, 900, true}, {productionStateDir + `-other`, 0, false}, {`C:\work\tailroute-client`, 1800, false}, {productionStateDir, -1, false}} {
		if (validateLifetime(c.path, c.seconds) == nil) != c.valid {
			t.Fatal("lifetime boundary", c)
		}
	}
}

func TestReadyIdentityDoesNotFlapDuringHealthyValidation(t *testing.T) {
	dir := t.TempDir()
	writeFixtureIdentity(t, dir, "naux")
	g, _ := prepareIdentity(dir, true)
	s := selfFixture("naux")
	if e := g.observe(s); e != nil {
		t.Fatal(e)
	}
	stop := make(chan struct{})
	bad := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if !g.ready.Load() {
					select {
					case bad <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	for i := 0; i < 30; i++ {
		if e := g.observe(s); e != nil {
			t.Fatal(e)
		}
	}
	close(stop)
	select {
	case <-bad:
		t.Fatal("healthy validation temporarily revoked identity")
	default:
	}
}

func TestExistingIndependentStateReadOnly(t *testing.T) {
	if os.Getenv("PAIR_VALIDATE_EXISTING") != "1" {
		t.Skip("explicit existing independent state validation only")
	}
	id, e := validatePersistedIdentity(filepath.Join("..", "tailroute-client", "tsnet-state", "tailscaled.state"), false)
	if e != nil || id == "" {
		t.Fatal("existing independent profile invalid")
	}
}
