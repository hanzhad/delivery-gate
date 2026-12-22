package main

import (
	"net/http"
	"net/url"
	"strings"
)

const loopbackOrigin = "http://127.0.0.1"

// wrapWailsHandler rewrites Wails WebView2 virtual-host Origin headers to a
// loopback origin so the Control Plane CSRF check accepts in-process requests.
func wrapWailsHandler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isWailsOrigin(r.Header.Get("Origin")) {
			clone := r.Clone(r.Context())
			clone.Header.Set("Origin", loopbackOrigin)
			next.ServeHTTP(w, clone)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isWailsOrigin(raw string) bool {
	orig := strings.TrimSpace(raw)
	if orig == "" {
		return false
	}
	u, err := url.Parse(orig)
	if err != nil || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "wails":
	default:
		return false
	}
	return strings.EqualFold(u.Hostname(), "wails.localhost")
}
