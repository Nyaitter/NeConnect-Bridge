// Package browser は、外へ出るやり取りを普通のブラウザからのものと同じ形に整える。
// 名乗りと、その場面でブラウザが添えるヘッダをまとめて持つ。
package browser

import (
	"net/http"
	"strings"
)

// UserAgent は、名乗るブラウザの版。
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

// ClientHints は、Chrome が添えるクライアントヒントの値。
const (
	SecChUa         = `"Chromium";v="143", "Google Chrome";v="143", "Not A(Brand";v="24"`
	SecChUaMobile   = "?0"
	SecChUaPlatform = `"Windows"`
	AcceptLanguage  = "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"
)

// Kind は、そのやり取りがブラウザで何に当たるか。
type Kind int

const (
	// Document は、ページをそのまま開くやり取り。
	Document Kind = iota
	// API は、画面の裏で走る問い合わせ。
	API
	// Upload は、入力内容を送るやり取り。
	Upload
	// Asset は、画像などの部品を取りに行くやり取り。
	Asset
	// Socket は、WebSocket を開くやり取り。
	Socket
)

// Origin は、URL から scheme://host を取り出す。
func Origin(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return raw[:i+3] + rest
}

// Apply は、req にその場面のヘッダを添える。
func Apply(req *http.Request, origin string, kind Kind) {
	if req == nil {
		return
	}
	if origin == "" && req.URL != nil {
		origin = req.URL.Scheme + "://" + req.URL.Host
	}
	ApplyHeader(req.Header, origin, kind)
}

// ApplyHeader は、ヘッダの並びにその場面の項目を添える。
// すでに入っている項目はそのままにする。
func ApplyHeader(h http.Header, origin string, kind Kind) {
	if h == nil {
		return
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", UserAgent)
	}
	if h.Get("Accept-Language") == "" {
		h.Set("Accept-Language", AcceptLanguage)
	}
	if h.Get("Sec-Ch-Ua") == "" {
		h.Set("Sec-Ch-Ua", SecChUa)
		h.Set("Sec-Ch-Ua-Mobile", SecChUaMobile)
		h.Set("Sec-Ch-Ua-Platform", SecChUaPlatform)
	}

	site, mode, dest := "same-origin", "cors", "empty"
	switch kind {
	case Document:
		site, mode, dest = "none", "navigate", "document"
		if h.Get("Accept") == "" {
			h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
		}
		h.Set("Upgrade-Insecure-Requests", "1")
	case Upload:
		if h.Get("Accept") == "" {
			h.Set("Accept", "*/*")
		}
	case Asset:
		site, mode, dest = "same-origin", "no-cors", "image"
		if h.Get("Accept") == "" {
			h.Set("Accept", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8")
		}
	case Socket:
		site, mode, dest = "same-origin", "websocket", "empty"
	case API:
		if h.Get("Accept") == "" {
			h.Set("Accept", "*/*")
		}
	}

	if h.Get("Sec-Fetch-Site") == "" {
		h.Set("Sec-Fetch-Site", site)
		h.Set("Sec-Fetch-Mode", mode)
		h.Set("Sec-Fetch-Dest", dest)
	}
	if origin != "" {
		if h.Get("Origin") == "" {
			h.Set("Origin", origin)
		}
		if kind != Socket && h.Get("Referer") == "" {
			h.Set("Referer", origin+"/")
		}
	}
}
