package endpoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLegacyPathsUseBridgePrefix(t *testing.T) {
	p := LegacyPaths()
	if p.WS != "/bridge/server" {
		t.Fatalf("ws = %q", p.WS)
	}
	if p.Asset != "/bridge/assets/logo.png" {
		t.Fatalf("asset = %q", p.Asset)
	}
	if _, err := Sibling("https://host/bridge/server", p.WS); err != nil {
		t.Fatalf("sibling failed: %v", err)
	}
}

func TestFromManifest(t *testing.T) {
	raw := map[string]any{
		"ws": "/api/v1/sync", "stream": "/api/v1/events", "upload": "/api/v1/events/upload",
		"asset": "/cdn/assets/logo.png", "h2": "/api/v1/chunk/stream", "range": "/api/v1/chunk",
		"poll": "/api/v1/sync/poll", "generate": "/api/v1/sync/new",
	}
	p, ok := FromManifest(raw)
	if !ok {
		t.Fatal("manifest was not accepted")
	}
	if p.Range != "/api/v1/chunk" {
		t.Fatalf("range = %q", p.Range)
	}

	delete(raw, "poll")
	if _, ok := FromManifest(raw); ok {
		t.Fatal("incomplete manifest was accepted")
	}
}

func TestFromManifestRejectsUnsafePaths(t *testing.T) {
	base := map[string]any{
		"ws": "/api/v1/sync", "stream": "/api/v1/events", "upload": "/api/v1/events/upload",
		"asset": "/cdn/assets/logo.png", "h2": "/api/v1/chunk/stream", "range": "/api/v1/chunk",
		"poll": "/api/v1/sync/poll", "generate": "/api/v1/sync/new",
	}
	base["range"] = "https://other.example/chunk"
	if _, ok := FromManifest(base); ok {
		t.Fatal("absolute url was accepted as a path")
	}
}

func TestSiblingKeepsOriginAndReplacesPath(t *testing.T) {
	got, err := Sibling("https://host:8443/bridge/server?mode=speed", "/api/v1/sync")
	if err != nil {
		t.Fatalf("sibling: %v", err)
	}
	want := "https://host:8443/api/v1/sync"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	origin, err := Origin(got)
	if err != nil || origin != "https://host:8443" {
		t.Fatalf("origin = %q, %v", origin, err)
	}
}

func TestDiscoverReadsManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("no user agent")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","paths":{"ws":"/api/v1/sync","stream":"/api/v1/events","upload":"/api/v1/events/upload","asset":"/cdn/assets/logo.png","h2":"/api/v1/chunk/stream","range":"/api/v1/chunk","poll":"/api/v1/sync/poll","generate":"/api/v1/sync/new"}}`))
	}))
	defer srv.Close()

	paths, ok := Discover(context.Background(), srv.Client(), srv.URL+LegacyPaths().WS)
	if !ok {
		t.Fatal("manifest was not read")
	}
	if paths.Stream != "/api/v1/events" {
		t.Fatalf("stream = %q", paths.Stream)
	}
}

func TestDiscoverIgnoresOtherAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html></html>`))
	}))
	defer srv.Close()

	if _, ok := Discover(context.Background(), srv.Client(), srv.URL+LegacyPaths().WS); ok {
		t.Fatal("html page was read as a manifest")
	}
}
