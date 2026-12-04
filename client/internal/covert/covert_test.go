package covert

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestBuildClientHelloLooksLikeTLS(t *testing.T) {
	raw := buildClientHello("bridge.example.jp")
	if raw[0] != 0x16 || raw[1] != 0x03 {
		t.Fatalf("not a handshake record: % x", raw[:5])
	}
	length := int(raw[3])<<8 | int(raw[4])
	if length != len(raw)-5 {
		t.Fatalf("record length %d, body %d", length, len(raw)-5)
	}
	body := raw[5:]
	if body[0] != 0x01 {
		t.Fatalf("handshake type = %d", body[0])
	}
	// 先頭だけでなく、SNI と ALPN が入った並びになっている。
	if !bytes.Contains(body, []byte("bridge.example.jp")) {
		t.Fatal("server name is missing")
	}
	if !bytes.Contains(body, []byte{0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 'h', '2'}) {
		t.Fatal("alpn extension is missing")
	}
	if !bytes.Contains(body, []byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03}) {
		t.Fatal("supported versions extension is missing")
	}
	if len(body) < 240 {
		t.Fatalf("hello is too short: %d", len(body))
	}
}

func TestFakeHandshakeAcceptsServerHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		head := make([]byte, 5)
		if _, err := io.ReadFull(server, head); err != nil {
			return
		}
		body := make([]byte, int(head[3])<<8|int(head[4]))
		if _, err := io.ReadFull(server, body); err != nil {
			return
		}
		if !bytes.Contains(body, []byte{0x00, 0x2b}) {
			t.Error("client hello has no supported versions")
		}
		// ServerHello の形で返す。
		reply := []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02, 0x00, 0x00, 0x0c}
		reply = append(reply, make([]byte, 12)...)
		_, _ = server.Write(reply)
		// そのまま中身を受け取る。
		buf := make([]byte, 4)
		_, _ = io.ReadFull(server, buf)
	}()

	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if err := fakeHandshake(client, "host.example"); err != nil {
		t.Fatalf("fakeHandshake: %v", err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("write after handshake: %v", err)
	}
	<-done
}

func TestSplitRecordsSplitsClientHello(t *testing.T) {
	raw := buildClientHello("host.example")
	parts := splitRecords(raw)
	if len(parts) < 2 {
		t.Fatalf("record was not split: %d", len(parts))
	}
	if !bytes.Equal(bytes.Join(parts, nil), raw) {
		t.Fatal("split parts do not reassemble")
	}
}
