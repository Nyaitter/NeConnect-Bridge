package covert

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"neconnectbridge/internal/browser"
)

// FragConn は、最初の書き込みを細かく分けて送る接続。
// 一続きの ClientHello として読まれないよう、TLS の記録ごとに二つへ割る。
type FragConn struct {
	net.Conn
	once sync.Once
}

func NewFragConn(c net.Conn) *FragConn {
	return &FragConn{Conn: c}
}

func (c *FragConn) Write(p []byte) (int, error) {
	first := false
	c.once.Do(func() { first = true })
	if !first {
		return c.Conn.Write(p)
	}
	total := 0
	for _, part := range splitRecords(p) {
		n, err := c.Conn.Write(part)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// splitRecords は、TLS の記録を境目で二つに割る。
// 記録として読めないデータは、同じくらいの三つに分ける。
func splitRecords(p []byte) [][]byte {
	var out [][]byte
	rest := p
	for len(rest) > 0 {
		if len(rest) < 5 {
			out = append(out, rest)
			break
		}
		length := int(rest[3])<<8 | int(rest[4])
		readable := rest[0] >= 20 && rest[0] <= 24 && rest[1] == 0x03 && length > 0 && length+5 <= len(rest)
		if !readable {
			out = append(out, splitEven(rest)...)
			break
		}
		rec := rest[:5+length]
		cut := 5 + randomOffset(length-1)
		out = append(out, rec[:cut], rec[cut:])
		rest = rest[5+length:]
	}
	if len(out) == 0 {
		out = append(out, p)
	}
	return out
}

// randomOffset は、1 以上 span 以下の位置を返す。
func randomOffset(span int) int {
	if span <= 1 {
		return span
	}
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return span / 2
	}
	return 1 + int(b[0])%span
}

// splitEven は、データを同じくらいの三つに分ける。
func splitEven(p []byte) [][]byte {
	if len(p) < 3 {
		return [][]byte{p}
	}
	third := len(p) / 3
	return [][]byte{p[:third], p[third : 2*third], p[2*third:]}
}

// DialFakeTLS は接続の先頭に TLS のやり取りを装ったやり取りを挟む。
func DialFakeTLS(addr string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	host, _, _ := net.SplitHostPort(addr)
	if err := fakeHandshake(conn, host); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func fakeHandshake(conn net.Conn, name string) error {
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	defer conn.SetDeadline(time.Time{})

	hello := buildClientHello(name)
	if _, err := conn.Write(hello); err != nil {
		return err
	}

	var reply [5]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 0x16 {
		return errors.New("unexpected reply")
	}
	length := int(reply[3])<<8 | int(reply[4])
	if length <= 0 || length > 8192 {
		return errors.New("invalid reply length")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	// 相手が ServerHello を返す形でも、これまでの乱数だけの形でも受け取る。
	if len(body) == 0 {
		return errors.New("empty reply")
	}
	return nil
}

// buildClientHello は、TLS 1.3 を申し出る ClientHello を記録ごと組み立てる。
// 先頭だけ TLS を装い、残りを乱数で埋める形ではなく、実在する構造にする。
func buildClientHello(name string) []byte {
	body := make([]byte, 0, 1200)
	body = append(body, 0x03, 0x03) // legacy_version
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)

	session := make([]byte, 32)
	_, _ = rand.Read(session)
	body = append(body, byte(len(session)))
	body = append(body, session...)

	ciphers := []uint16{
		0x1301, 0x1302, 0x1303,
		0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8,
		0xc013, 0xc014,
		0x009c, 0x009d, 0x002f, 0x0035,
	}
	var cs []byte
	for _, c := range ciphers {
		cs = binary.BigEndian.AppendUint16(cs, c)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(cs)))
	body = append(body, cs...)
	body = append(body, 0x01, 0x00) // null compression

	var exts []byte
	// server_name
	if name != "" {
		host := []byte(name)
		nameList := make([]byte, 0, len(host)+3)
		nameList = append(nameList, 0x00)
		nameList = binary.BigEndian.AppendUint16(nameList, uint16(len(host)))
		nameList = append(nameList, host...)
		data := make([]byte, 0, len(nameList)+2)
		data = binary.BigEndian.AppendUint16(data, uint16(len(nameList)))
		data = append(data, nameList...)
		exts = appendExtension(exts, 0x0000, data)
	}
	// extended_master_secret
	exts = appendExtension(exts, 0x0017, nil)
	// renegotiation_info
	exts = appendExtension(exts, 0xff01, []byte{0x00})
	// supported_groups: x25519, secp256r1, secp384r1
	exts = appendExtension(exts, 0x000a, []byte{0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18})
	// ec_point_formats
	exts = appendExtension(exts, 0x000b, []byte{0x01, 0x00})
	// session_ticket
	exts = appendExtension(exts, 0x0023, nil)
	// application_layer_protocol_negotiation: h2, http/1.1
	exts = appendExtension(exts, 0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})
	// status_request
	exts = appendExtension(exts, 0x0005, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
	// signature_algorithms
	exts = appendExtension(exts, 0x000d, []byte{
		0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
		0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
	})
	// supported_versions: TLS 1.3, 1.2
	exts = appendExtension(exts, 0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	// psk_key_exchange_modes
	exts = appendExtension(exts, 0x002d, []byte{0x02, 0x01, 0x01})
	// key_share: x25519
	share := make([]byte, 32)
	_, _ = rand.Read(share)
	entry := []byte{0x00, 0x1d, 0x00, 0x20}
	entry = append(entry, share...)
	ks := []byte{0x00, 0x24}
	ks = append(ks, entry...)
	exts = appendExtension(exts, 0x0033, ks)

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	handshake := []byte{0x01}
	handshake = append(handshake, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	record := []byte{0x16, 0x03, 0x01}
	record = binary.BigEndian.AppendUint16(record, uint16(len(handshake)))
	return append(record, handshake...)
}

// appendExtension は、種類と中身を拡張の並びに足す。
func appendExtension(exts []byte, kind uint16, data []byte) []byte {
	exts = binary.BigEndian.AppendUint16(exts, kind)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(data)))
	return append(exts, data...)
}

func newSessionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sseConn はイベント配信の受信とフォーム送信の組み合わせで通信する。
type sseConn struct {
	streamURL string
	uploadURL string
	client    *http.Client
	chunks    chan []byte
	pending   []byte
	closeOnce sync.Once
	cancel    chan struct{}
	writeMu   sync.Mutex
	stop      func()
	body      io.Closer
}

func DialSSE(ctx context.Context, origin string, client *http.Client) (net.Conn, error) {
	return DialSSEAt(ctx, origin+"/bridge/stream", origin+"/bridge/upload", client)
}

// DialSSEAt は、受信と送信の受け口を指定して開く。
func DialSSEAt(ctx context.Context, streamURL, uploadURL string, client *http.Client) (net.Conn, error) {
	sid := newSessionID()
	sep := "?"
	if strings.Contains(streamURL, "?") {
		sep = "&"
	}
	useP := "?"
	if strings.Contains(uploadURL, "?") {
		useP = "&"
	}
	conn := &sseConn{
		streamURL: streamURL + sep + "sid=" + sid,
		uploadURL: uploadURL + useP + "sid=" + sid,
		client:    client,
		chunks:    make(chan []byte, 64),
		cancel:    make(chan struct{}),
	}
	// 開くまでは待ち時間に上限を置き、開いた後はこの流れだけで閉じる。
	streamCtx, streamStop := context.WithCancel(context.WithoutCancel(ctx))
	conn.stop = streamStop
	req, err := http.NewRequestWithContext(streamCtx, "GET", conn.streamURL, nil)
	if err != nil {
		streamStop()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	browser.Apply(req, "", browser.Document)
	openTimer := time.AfterFunc(12*time.Second, streamStop)
	resp, err := client.Do(req)
	if !openTimer.Stop() && err == nil {
		streamStop()
		err = errors.New("stream open timed out")
	}
	if err != nil {
		streamStop()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		streamStop()
		return nil, fmt.Errorf("stream unavailable: %d", resp.StatusCode)
	}
	conn.body = resp.Body
	go conn.readLoop(resp)
	return conn, nil
}

func (c *sseConn) readLoop(resp *http.Response) {
	defer close(c.chunks)
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[6:]))
		if err != nil || len(raw) == 0 {
			continue
		}
		select {
		case c.chunks <- raw:
		case <-c.cancel:
			return
		}
	}
}

func (c *sseConn) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		chunk, ok := <-c.chunks
		if !ok {
			return 0, io.EOF
		}
		c.pending = chunk
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *sseConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "blob.bin")
	if err != nil {
		return 0, err
	}
	if _, err := part.Write(p); err != nil {
		return 0, err
	}
	if err := writer.Close(); err != nil {
		return 0, err
	}
	req, err := http.NewRequest("POST", c.uploadURL, &body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	browser.Apply(req, "", browser.Upload)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("upload failed: %d", resp.StatusCode)
	}
	return len(p), nil
}

func (c *sseConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.cancel)
		if c.stop != nil {
			c.stop()
		}
		if c.body != nil {
			_ = c.body.Close()
		}
	})
	return nil
}

func (c *sseConn) LocalAddr() net.Addr                { return tunnelAddr("sse") }
func (c *sseConn) RemoteAddr() net.Addr               { return tunnelAddr(c.streamURL) }
func (c *sseConn) SetDeadline(t time.Time) error      { return nil }
func (c *sseConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sseConn) SetWriteDeadline(t time.Time) error { return nil }

// assetConn は画像取得とクッキー送信の組み合わせで通信する。
type assetConn struct {
	assetURL   string
	cookieName string
	client     *http.Client
	mu         sync.Mutex
	pending    []byte
	idleWait   time.Duration
	closeOnce  sync.Once
	closed     bool
	writeMu    sync.Mutex
}

const assetChunk = 1200

func DialAsset(ctx context.Context, origin string, client *http.Client) (net.Conn, error) {
	return DialAssetWith(ctx, origin+"/bridge/assets/logo.png", "nctb", client)
}

// DialAssetAt は、画像に見立てた受け口を指定して開く。
func DialAssetAt(ctx context.Context, assetURL string, client *http.Client) (net.Conn, error) {
	return DialAssetWith(ctx, assetURL, "cid", client)
}

// DialAssetWith は、受け口とクッキーの名前を指定して開く。
func DialAssetWith(ctx context.Context, assetURL, cookieName string, client *http.Client) (net.Conn, error) {
	sep := "?"
	if strings.Contains(assetURL, "?") {
		sep = "&"
	}
	conn := &assetConn{
		assetURL:   assetURL + sep + "sid=" + newSessionID(),
		cookieName: cookieName,
		client:     client,
	}
	data, err := conn.fetch(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn.pending = data
	return conn, nil
}

func (c *assetConn) fetch(ctx context.Context, payload []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.assetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	browser.Apply(req, "", browser.Asset)
	if len(payload) > 0 {
		name := c.cookieName
		if name == "" {
			name = "cid"
		}
		req.Header.Set("Cookie", name+"="+base64.RawURLEncoding.EncodeToString(payload))
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asset unavailable: %d", resp.StatusCode)
	}
	if len(body) < 8+25+12 {
		return nil, errors.New("short response")
	}
	return body[8+25 : len(body)-12], nil
}

func (c *assetConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.pending) > 0 {
			n := copy(p, c.pending)
			c.pending = c.pending[n:]
			c.mu.Unlock()
			return n, nil
		}
		c.mu.Unlock()
		data, err := c.fetch(context.Background(), nil)
		if err != nil {
			return 0, err
		}
		if len(data) == 0 {
			if c.idleWait == 0 {
				c.idleWait = 3 * time.Millisecond
			} else if c.idleWait < 100*time.Millisecond {
				c.idleWait *= 2
				if c.idleWait > 100*time.Millisecond {
					c.idleWait = 100 * time.Millisecond
				}
			}
			time.Sleep(c.idleWait)
			continue
		}
		c.idleWait = 0
		c.mu.Lock()
		c.pending = append(c.pending, data...)
		c.mu.Unlock()
	}
}

func (c *assetConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	rest := p
	for len(rest) > 0 {
		size := assetChunk
		if len(rest) < size {
			size = len(rest)
		}
		data, err := c.fetch(context.Background(), rest[:size])
		if err != nil {
			return total, err
		}
		if len(data) > 0 {
			c.mu.Lock()
			c.pending = append(c.pending, data...)
			c.mu.Unlock()
		}
		total += size
		rest = rest[size:]
	}
	return total, nil
}

func (c *assetConn) Close() error {
	c.closeOnce.Do(func() { c.closed = true })
	return nil
}

func (c *assetConn) LocalAddr() net.Addr                { return tunnelAddr("asset") }
func (c *assetConn) RemoteAddr() net.Addr               { return tunnelAddr(c.assetURL) }
func (c *assetConn) SetDeadline(t time.Time) error      { return nil }
func (c *assetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *assetConn) SetWriteDeadline(t time.Time) error { return nil }

type tunnelAddr string

func (a tunnelAddr) Network() string { return "https" }
func (a tunnelAddr) String() string  { return string(a) }

const userAgent = browser.UserAgent

// AltPortURL は同じホストの別ポートを指す URL を返す。
func AltPortURL(raw string, port string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("host is empty")
	}
	u.Host = net.JoinHostPort(host, port)
	return u.String(), nil
}
