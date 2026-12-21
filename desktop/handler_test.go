package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrapWailsHandlerRewritesWailsOrigins(t *testing.T) {
	cases := []struct {
		name   string
		origin string
	}{
		{name: "http_wails_localhost", origin: "http://wails.localhost"},
		{name: "wails_scheme_localhost", origin: "wails://wails.localhost"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotOrigin string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotOrigin = r.Header.Get("Origin")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			})

			h := wrapWailsHandler(next)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/status", nil)
			req.Header.Set("Origin", tc.origin)
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d", rec.Code)
			}
			if gotOrigin != "http://127.0.0.1" {
				t.Fatalf("expected rewritten Origin %q for %q, got %q", "http://127.0.0.1", tc.origin, gotOrigin)
			}
		})
	}
}

func TestWrapWailsHandlerPreservesExternalOrigins(t *testing.T) {
	cases := []struct {
		name   string
		origin string
	}{
		{name: "external_https_origin", origin: "https://evil.example"},
		{name: "empty_origin", origin: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotOrigin string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotOrigin = r.Header.Get("Origin")
				w.WriteHeader(http.StatusOK)
			})

			h := wrapWailsHandler(next)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/status", nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d", rec.Code)
			}
			if gotOrigin != tc.origin {
				t.Fatalf("expected Origin %q to remain unchanged, got %q", tc.origin, gotOrigin)
			}
		})
	}
}

func TestDesktopSubModuleIsolation(t *testing.T) {
	desktopModPath := filepath.Join(".", "go.mod")
	desktopModRaw, err := os.ReadFile(desktopModPath)
	if err != nil {
		t.Fatalf("expected desktop/go.mod to exist: %v", err)
	}
	desktopMod := string(desktopModRaw)
	if !strings.Contains(desktopMod, "module github.com/hanzhad/delivery-gate/desktop") {
		t.Fatalf("expected desktop/go.mod to declare module github.com/hanzhad/delivery-gate/desktop, got:\n%s", desktopMod)
	}

	rootModPath := filepath.Join("..", "go.mod")
	rootModRaw, err := os.ReadFile(rootModPath)
	if err != nil {
		t.Fatalf("failed to read root go.mod: %v", err)
	}
	rootMod := string(rootModRaw)
	if !strings.Contains(rootMod, "module github.com/hanzhad/delivery-gate") {
		t.Fatalf("expected root go.mod to declare module github.com/hanzhad/delivery-gate, got:\n%s", rootMod)
	}
	for _, line := range strings.Split(rootMod, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if trimmed == "require" || strings.HasPrefix(trimmed, "require ") || strings.HasPrefix(trimmed, "require(") {
			t.Fatalf("root go.mod must remain free of require directives, found line %q", trimmed)
		}
	}
}
