package main

import (
	"bytes"
	"net/http/httptest"
	"testing"
)

func TestBenchmarkResources(t *testing.T) {
	data := bytes.Repeat([]byte{0x29}, 1<<20)
	h := benchmarkHandler(data)
	for _, tc := range []struct {
		method, path, rangeHeader string
		code, body                int
	}{{"HEAD", "/routebench.bin", "", 200, 0}, {"GET", "/routebench.bin", "", 200, len(data)}, {"GET", "/routebench.bin", "bytes=0-131071", 206, 131072}, {"POST", "/routebench.bin", "", 405, 0}, {"GET", "/private", "", 404, -1}, {"GET", "/routebench.bin?x=1", "", 404, -1}} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.rangeHeader != "" {
			req.Header.Set("Range", tc.rangeHeader)
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.code || (tc.body >= 0 && res.Body.Len() != tc.body) {
			t.Fatalf("%s %s: status=%d bytes=%d", tc.method, tc.path, res.Code, res.Body.Len())
		}
		if tc.rangeHeader != "" && res.Header().Get("Content-Range") != "bytes 0-131071/1048576" {
			t.Fatal("invalid content range")
		}
	}
}
