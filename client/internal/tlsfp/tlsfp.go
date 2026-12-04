// Package tlsfp は、TLS のやり取りをよくあるブラウザと同じ形で始める。
//
// 標準の crypto/tls は Go 固有の並びで ClientHello を作るため、
// 通信の中身ではなく握手の形だけで見分けられてしまう。
// ここでは Chrome の並びを借り、そのうえで ALPN だけをこちらに合わせる。
package tlsfp

import (
	"context"
	"crypto/tls"
	"net"

	utls "github.com/refraction-networking/utls"
)

// helloID は、借りるブラウザの並び。
var helloID = utls.HelloChrome_Auto

// Client は raw の上で握手し、終わった接続を返す。
// ALPN は nextProtos の並びに置き換える。
func Client(ctx context.Context, raw net.Conn, serverName string, nextProtos []string) (net.Conn, error) {
	cfg := &utls.Config{
		ServerName: serverName,
		NextProtos: nextProtos,
		MinVersion: utls.VersionTLS12,
	}
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return nil, err
	}
	if len(nextProtos) > 0 {
		setALPN(&spec, nextProtos)
	}
	conn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := conn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return &tlsConn{UConn: conn}, nil
}

// setALPN は、並びの中の ALPN だけを置き換える。
func setALPN(spec *utls.ClientHelloSpec, protos []string) {
	for i, ext := range spec.Extensions {
		alpn, ok := ext.(*utls.ALPNExtension)
		if !ok {
			continue
		}
		alpn.AlpnProtocols = append([]string(nil), protos...)
		spec.Extensions[i] = alpn
		return
	}
	spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: append([]string(nil), protos...)})
}

// tlsConn は、utls の接続を crypto/tls の接続として見せる。
// 標準の HTTP の仕組みは、この見え方が無いと ALPN の結果を読めない。
type tlsConn struct {
	*utls.UConn
}

func (c *tlsConn) ConnectionState() tls.ConnectionState {
	state := c.UConn.ConnectionState()
	out := tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  true,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
	if !state.HandshakeComplete {
		out.NegotiatedProtocolIsMutual = false
	}
	return out
}
