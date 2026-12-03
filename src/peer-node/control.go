package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Only srv.LocalClient() is ever supplied by main. There is deliberately no
// default LocalClient, OS named pipe, shell command or stock daemon fallback.
type auxiliaryClient interface {
	Status(context.Context) (*ipnstate.Status, error)
	Ping(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error)
	DebugActionBody(context.Context, string, io.Reader) error
	DebugAction(context.Context, string) error
}

type auxiliaryStatus struct {
	BackendState           string
	SelfOnline             *bool
	SelfRelay              string
	SelfNodeID             string
	IdentityVerified       bool
	TargetNodeID           string
	TargetIP               string
	TargetOnline           bool
	TargetVerified         bool
	TargetRelay            string
	TargetDirect           bool
	TargetRxBytes          int64
	TargetTxBytes          int64
	ApplicationMeterSchema int `json:",omitempty"`
	BusinessRxBytes        int64
	BusinessTxBytes        int64
	ProbeRxBytes           int64
	ProbeTxBytes           int64
}

func readAuxiliaryStatus(s *ipnstate.Status, p *peerPolicy) auxiliaryStatus {
	r := auxiliaryStatus{TargetNodeID: p.nodeID, TargetIP: p.ip.String()}
	if s == nil {
		return r
	}
	r.BackendState = s.BackendState
	if s.Self != nil {
		b := s.Self.Online
		r.SelfOnline = &b
		r.SelfRelay = s.Self.Relay
		r.SelfNodeID = string(s.Self.ID)
	}
	for _, peer := range s.Peer {
		if peer == nil || string(peer.ID) != p.nodeID || p.nodeID == "" {
			continue
		}
		for _, ip := range peer.TailscaleIPs {
			if ip == p.ip {
				r.TargetOnline = peer.Online
				r.TargetRelay = peer.Relay
				r.TargetDirect = peer.CurAddr != ""
				r.TargetRxBytes = peer.RxBytes
				r.TargetTxBytes = peer.TxBytes
				r.TargetVerified = s.BackendState == "Running" && peer.Online
			}
		}
	}
	return r
}

type controlInstance struct {
	Pid        int
	StartedUtc string
	SessionId  string
}

func newControlHandler(client auxiliaryClient, policy *peerPolicy, token string, identity *identityGuard, instance controlInstance, meters ...*trafficMeter) http.Handler {
	mutations := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		send := func(code int, v any) {
			b, _ := json.Marshal(v)
			payload := map[string]any{}
			_ = json.Unmarshal(b, &payload)
			payload["Pid"] = instance.Pid
			payload["StartedUtc"] = instance.StartedUtc
			payload["SessionId"] = instance.SessionId
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(payload)
		}
		fail := func(code int, reason string) { send(code, map[string]string{"Error": reason}) }
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || host != "127.0.0.1" {
			fail(403, "LoopbackRequired")
			return
		}
		if r.Header.Get("Origin") != "" {
			fail(403, "BrowserOriginRejected")
			return
		}
		auth := r.Header.Get("Authorization")
		if len(token) != 64 || subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+token)) != 1 {
			fail(401, "AuthenticationRequired")
			return
		}
		if r.URL.RawQuery != "" || r.URL.Fragment != "" || r.ContentLength != 0 {
			fail(400, "ParametersNotAllowed")
			return
		}
		switch r.URL.Path {
		case "/status":
			if r.Method != "GET" {
				fail(405, "MethodNotAllowed")
				return
			}
		case "/ping", "/prefer-hkg":
			if r.Method != "POST" {
				fail(405, "MethodNotAllowed")
				return
			}
		default:
			fail(404, "UnknownOperation")
			return
		}
		if r.Method == "POST" {
			select {
			case mutations <- struct{}{}:
				defer func() { <-mutations }()
			default:
				fail(429, "OperationInProgress")
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		snapshot, err := client.Status(ctx)
		if err != nil || snapshot == nil {
			policy.verified.Store(false)
			fail(503, "AuxiliaryStatusUnavailable")
			return
		}
		if identity.observe(snapshot) != nil {
			policy.verified.Store(false)
			fail(503, "IdentityMismatch")
			return
		}
		policy.update(snapshot)
		status := readAuxiliaryStatus(snapshot, policy)
		if len(meters) > 0 && meters[0] != nil {
			status.ApplicationMeterSchema = 1
			status.BusinessRxBytes, status.BusinessTxBytes, status.ProbeRxBytes, status.ProbeTxBytes = meters[0].snapshot()
		}
		status.IdentityVerified = identity.ready.Load()
		status.TargetVerified = status.TargetVerified && status.IdentityVerified
		if r.URL.Path == "/status" {
			send(200, status)
			return
		}
		if snapshot.BackendState != "Running" || !identity.ready.Load() {
			fail(409, "AuxiliaryAuthenticationRequired")
			return
		}
		if r.URL.Path == "/ping" {
			if !status.TargetVerified {
				fail(409, "TargetIdentityUnavailable")
				return
			}
			pingCtx, pingCancel := context.WithTimeout(ctx, 4*time.Second)
			result, err := client.Ping(pingCtx, policy.ip, tailcfg.PingTSMP)
			pingCancel()
			if err != nil && errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
				send(200, map[string]any{"Outcome": "KnownFailure", "Reason": "TargetPingDeadline", "Success": false})
				return
			}
			if err != nil || result == nil {
				send(200, map[string]any{"Outcome": "Unknown", "Reason": "AuxiliaryPingUnavailable", "Success": false})
				return
			}
			if result.Err != "" {
				send(200, map[string]any{"Outcome": "KnownFailure", "Reason": "TargetDidNotRespond", "Success": false})
				return
			}
			if result.IP != policy.ip.String() || math.IsNaN(result.LatencySeconds) || math.IsInf(result.LatencySeconds, 0) || result.LatencySeconds < 0 {
				send(200, map[string]any{"Outcome": "Unknown", "Reason": "InvalidPingResult", "Success": false})
				return
			}
			// Never return NodeName, endpoint, auth URL, raw errors or another peer.
			send(200, map[string]any{"Outcome": "KnownSuccess", "Reason": "TargetResponded", "Success": true, "TargetIP": policy.ip.String(), "LatencyMilliseconds": result.LatencySeconds * 1000, "Type": "TSMP"})
			return
		}
		// v1.104.7's CLI uses this same LocalClient operation and JSON integer.
		// Preference is a request only: the worker must observe actual SelfRelay.
		if err = client.DebugActionBody(ctx, "force-prefer-derp", strings.NewReader("20")); err != nil {
			fail(503, "PreferenceRequestFailed")
			return
		}
		if err = client.DebugAction(ctx, "restun"); err != nil {
			fail(503, "AuxiliaryRestunFailed")
			return
		}
		send(200, map[string]any{"Requested": true, "RegionID": 20, "Confirmed": false})
	})
}
