package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

type identityAnchor struct {
	SchemaVersion   int
	AuxStableNodeID string
	Fingerprint     string
}
type identityGuard struct {
	sync.Mutex
	dir    string
	anchor *identityAnchor
	ready  atomic.Bool
	failed atomic.Bool
}

func identityFingerprint(id string) string {
	h := sha256.Sum256([]byte("pair-aux-identity-v1:" + id))
	return hex.EncodeToString(h[:])
}
func boundedRead(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("identity file size/type invalid")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}
func exclusiveJSON(path string, value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	return e
}

// Validate structure and current profile keys, never pin rotating private keys or
// a hash of the whole file. No private field or raw parser error leaves this code.
func validatePersistedIdentity(path string, allowPending bool) (string, error) {
	b, e := boundedRead(path, 4<<20)
	if e != nil {
		return "", errors.New("IdentityStateMissingOrInvalid")
	}
	var state map[string][]byte
	if json.Unmarshal(b, &state) != nil || len(state) == 0 {
		return "", errors.New("IdentityStateMissingOrInvalid")
	}
	var machine key.MachinePrivate
	if machine.UnmarshalText(state["_machinekey"]) != nil || machine.IsZero() {
		return "", errors.New("IdentityStateMissingOrInvalid")
	}
	current := string(state["_current-profile"])
	if current == "" && allowPending {
		return "", nil
	}
	if !strings.HasPrefix(current, "profile-") || len(current) > 128 {
		return "", errors.New("IdentityProfileInvalid")
	}
	var prefs ipn.Prefs
	if json.Unmarshal(state[current], &prefs) != nil || prefs.Persist == nil || prefs.Persist.PrivateNodeKey.IsZero() {
		return "", errors.New("IdentityProfileInvalid")
	}
	id := string(prefs.Persist.NodeID)
	if id == "" && allowPending {
		return "", nil
	}
	var profiles map[ipn.ProfileID]*ipn.LoginProfile
	if id == "" || json.Unmarshal(state["_profiles"], &profiles) != nil {
		return "", errors.New("IdentityProfileInvalid")
	}
	found := false
	for _, profile := range profiles {
		if profile != nil && string(profile.Key) == current && string(profile.NodeID) == id {
			found = true
		}
	}
	if !found {
		return "", errors.New("IdentityProfileInvalid")
	}
	return id, nil
}

func prepareIdentity(dir string, enroll bool) (*identityGuard, error) {
	g := &identityGuard{dir: dir}
	anchorPath := filepath.Join(dir, "identity-anchor.json")
	statePath := filepath.Join(dir, "tsnet-state", "tailscaled.state")
	b, e := boundedRead(anchorPath, 4096)
	if e == nil {
		var a identityAnchor
		if json.Unmarshal(b, &a) != nil || a.SchemaVersion != 1 || a.AuxStableNodeID == "" || len(a.AuxStableNodeID) > 128 || a.Fingerprint != identityFingerprint(a.AuxStableNodeID) {
			return nil, errors.New("IdentityAnchorInvalid")
		}
		id, e := validatePersistedIdentity(statePath, false)
		if e != nil {
			return nil, e
		}
		if id != a.AuxStableNodeID {
			return nil, errors.New("IdentityMismatch")
		}
		g.anchor = &a
		return g, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("IdentityAnchorInvalid")
	}
	if !enroll || (isProductionStateDir(dir) && !initialEnrollmentAllowed(dir)) {
		return nil, errors.New("ExplicitWorkspaceEnrollmentRequired")
	}
	marker := filepath.Join(dir, "identity-initialized.json")
	_, markerErr := os.Stat(marker)
	_, stateErr := os.Stat(statePath)
	if markerErr == nil || stateErr == nil {
		if _, e = validatePersistedIdentity(statePath, true); e != nil {
			return nil, e
		}
	}
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return nil, errors.New("IdentityInitializationInvalid")
	}
	if errors.Is(markerErr, os.ErrNotExist) {
		if e = exclusiveJSON(marker, map[string]any{"SchemaVersion": 1, "Initialized": true}); e != nil {
			return nil, errors.New("IdentityInitializationInvalid")
		}
	}
	return g, nil
}

func (g *identityGuard) observe(s *ipnstate.Status) error {
	g.Lock()
	defer g.Unlock()
	if g.failed.Load() {
		g.ready.Store(false)
		return errors.New("IdentityMismatch")
	}
	if s == nil || s.BackendState != "Running" {
		g.ready.Store(false)
		return nil
	}
	if s.Self == nil || string(s.Self.ID) == "" {
		g.ready.Store(false)
		return nil
	}
	id := string(s.Self.ID)
	persisted, e := validatePersistedIdentity(filepath.Join(g.dir, "tsnet-state", "tailscaled.state"), false)
	if e != nil {
		g.ready.Store(false)
		g.failed.Store(true)
		return e
	}
	if persisted != id || (g.anchor != nil && g.anchor.AuxStableNodeID != id) {
		g.ready.Store(false)
		g.failed.Store(true)
		return errors.New("IdentityMismatch")
	}
	if g.anchor == nil {
		a := &identityAnchor{1, id, identityFingerprint(id)}
		if e = exclusiveJSON(filepath.Join(g.dir, "identity-anchor.json"), a); e != nil {
			g.ready.Store(false)
			g.failed.Store(true)
			return errors.New("IdentityAnchorWriteFailed")
		}
		g.anchor = a
	}
	g.ready.Store(true)
	return nil
}
