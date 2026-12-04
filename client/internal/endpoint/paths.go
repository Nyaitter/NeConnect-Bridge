package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"neconnectbridge/internal/browser"
)

var errBadURL = errors.New("bridge url is not usable")

// Paths は、ブリッジの各受け口の道筋。
// 見た目だけを差し替えられるよう、サーバーが名乗ったものをそのまま使う。
type Paths struct {
	WS       string
	Stream   string
	Upload   string
	Asset    string
	H2       string
	Range    string
	Poll     string
	Generate string
}

// LegacyPaths は、これまでの /bridge/... の並びを返す。
func LegacyPaths() Paths {
	return Paths{
		WS:       "/bridge/server",
		Stream:   "/bridge/stream",
		Upload:   "/bridge/upload",
		Asset:    "/bridge/assets/logo.png",
		H2:       "/bridge/h2",
		Range:    "/bridge/range",
		Poll:     "/bridge/poll",
		Generate: "/bridge/generate",
	}
}

// FromManifest は、サーバーが名乗った道筋を読む。
// 足りない項目はそのままでは使えないので、すべて揃っているときだけ受け取る。
func FromManifest(raw map[string]any) (Paths, bool) {
	if len(raw) == 0 {
		return Paths{}, false
	}
	get := func(key string) string {
		value, ok := raw[key].(string)
		if !ok {
			return ""
		}
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(value, "/") {
			return ""
		}
		return value
	}
	p := Paths{
		WS:       get("ws"),
		Stream:   get("stream"),
		Upload:   get("upload"),
		Asset:    get("asset"),
		H2:       get("h2"),
		Range:    get("range"),
		Poll:     get("poll"),
		Generate: get("generate"),
	}
	if p.WS == "" || p.Stream == "" || p.Upload == "" || p.Asset == "" ||
		p.H2 == "" || p.Range == "" || p.Poll == "" || p.Generate == "" {
		return Paths{}, false
	}
	return p, true
}

// Sibling は、基準の URL の道筋だけを差し替えた URL を返す。
func Sibling(base, path string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", errBadURL
	}
	u.Path = path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// Origin は、基準の URL から scheme://host を返す。
func Origin(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" {
		return "", errBadURL
	}
	return u.Scheme + "://" + u.Host, nil
}

// Discover は、ブリッジが名乗る受け口の道筋を問い合わせる。
// 名乗りが無い相手や、答えを得られないときは false を返す。
func Discover(ctx context.Context, client *http.Client, base string) (Paths, bool) {
	if client == nil || strings.TrimSpace(base) == "" {
		return Paths{}, false
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base, nil)
	if err != nil {
		return Paths{}, false
	}
	browser.Apply(req, "", browser.API)
	resp, err := client.Do(req)
	if err != nil {
		return Paths{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Paths{}, false
	}
	var out struct {
		Paths map[string]any `json:"paths"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&out); err != nil {
		return Paths{}, false
	}
	return FromManifest(out.Paths)
}
