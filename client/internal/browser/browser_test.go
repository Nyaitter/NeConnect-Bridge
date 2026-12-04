package browser

import (
	"net/http"
	"net/url"
	"testing"
)

func request(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url: %v", err)
	}
	req := &http.Request{URL: u, Header: http.Header{}}
	return req
}

func TestApplyAddsBrowserHeaders(t *testing.T) {
	req := request(t, "https://host.example/api/v1/events")
	Apply(req, "", API)
	for _, key := range []string{
		"User-Agent", "Accept-Language", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile",
		"Sec-Ch-Ua-Platform", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest",
		"Origin", "Referer",
	} {
		if req.Header.Get(key) == "" {
			t.Fatalf("%s is missing", key)
		}
	}
	if req.Header.Get("Origin") != "https://host.example" {
		t.Fatalf("origin = %q", req.Header.Get("Origin"))
	}
	if req.Header.Get("Sec-Fetch-Mode") != "cors" {
		t.Fatalf("mode = %q", req.Header.Get("Sec-Fetch-Mode"))
	}
}

func TestApplySocketHasNoReferer(t *testing.T) {
	req := request(t, "https://host.example/api/v1/sync")
	Apply(req, "https://host.example", Socket)
	if req.Header.Get("Referer") != "" {
		t.Fatalf("referer = %q", req.Header.Get("Referer"))
	}
	if req.Header.Get("Sec-Fetch-Mode") != "websocket" {
		t.Fatalf("mode = %q", req.Header.Get("Sec-Fetch-Mode"))
	}
}

func TestApplyKeepsExistingValues(t *testing.T) {
	req := request(t, "https://host.example/cdn/assets/logo.png")
	req.Header.Set("User-Agent", "given")
	Apply(req, "", Asset)
	if req.Header.Get("User-Agent") != "given" {
		t.Fatalf("user agent = %q", req.Header.Get("User-Agent"))
	}
	if req.Header.Get("Sec-Fetch-Dest") != "image" {
		t.Fatalf("dest = %q", req.Header.Get("Sec-Fetch-Dest"))
	}
}

func TestOrigin(t *testing.T) {
	cases := map[string]string{
		"https://host.example/a/b":    "https://host.example",
		"http://127.0.0.1:8090/x?y=1": "http://127.0.0.1:8090",
		"no-scheme":                   "",
	}
	for in, want := range cases {
		if got := Origin(in); got != want {
			t.Fatalf("Origin(%q) = %q, want %q", in, got, want)
		}
	}
}
