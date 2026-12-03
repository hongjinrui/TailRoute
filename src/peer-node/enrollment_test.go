package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnrollmentReceipt(t *testing.T) {
	dir := t.TempDir()
	if initialEnrollmentAllowed(dir) {
		t.Fatal("missing receipt accepted")
	}
	for _, minutes := range []int{-1, 10, 60} {
		b, _ := json.Marshal(map[string]any{"SchemaVersion": 1, "ExpiresUtc": time.Now().Add(time.Duration(minutes) * time.Minute).UTC().Format(time.RFC3339Nano)})
		if err := os.WriteFile(filepath.Join(dir, "enrollment-allowed.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		if initialEnrollmentAllowed(dir) != (minutes == 10) {
			t.Fatal("receipt expiry ignored")
		}
	}
}
func TestProbeResourcePath(t *testing.T) {
	for _, p := range []string{"/routebench.bin", "/assets/route-test.dat"} {
		if !validProbeResourcePath(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"", "/", "/../secret", "http://other/a", "/x?token=a", "/x#fragment", "/x'"} {
		if validProbeResourcePath(p) {
			t.Fatal(p)
		}
	}
}
