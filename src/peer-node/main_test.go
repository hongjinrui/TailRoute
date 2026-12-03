package main

import "testing"

func TestTargetIsolation(t *testing.T) {
	for _, a := range []string{"100.64.0.20:8080", "100.64.0.20:22", "100.64.0.20:65535"} {
		if !allowedTarget("tcp", a) {
			t.Fatal("selected target rejected")
		}
	}
	for _, a := range []string{"100.64.0.77:8080", "127.0.0.1:8080", "example.com:443", "100.64.0.20:0", "100.64.0.20:65536", "[::ffff:100.64.0.20]:80", "100.64.0.20.evil.invalid:8080"} {
		if allowedTarget("tcp", a) {
			t.Fatal("foreign/invalid target accepted")
		}
	}
	if !allowedTarget("udp", "100.64.0.20:53") {
		t.Fatal("selected UDP target rejected")
	}
}
