package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"time"
)

// The installer creates this short-lived receipt in the private state directory.
// Normal service starts never pass --enroll and continue using the anchored identity.
func initialEnrollmentAllowed(dir string) bool {
	b, err := boundedRead(filepath.Join(dir, "enrollment-allowed.json"), 4096)
	if err != nil {
		return false
	}
	var r struct {
		SchemaVersion int
		ExpiresUtc    string
	}
	if json.Unmarshal(b, &r) != nil || r.SchemaVersion != 1 {
		return false
	}
	expiry, err := time.Parse(time.RFC3339Nano, r.ExpiresUtc)
	return err == nil && time.Now().Before(expiry) && time.Until(expiry) <= 20*time.Minute
}

func validProbeResourcePath(s string) bool {
	if len(s) < 2 || len(s) > 256 || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return false
	}
	for _, c := range s {
		if !(c == '/' || c == '.' || c == '_' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
