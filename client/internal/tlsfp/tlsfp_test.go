package tlsfp

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

// ALPN は、借りた並びのままではなく、こちらが指定したものに置き換える。
func TestSetALPNReplacesPreset(t *testing.T) {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		t.Fatalf("spec: %v", err)
	}
	setALPN(&spec, []string{"http/1.1"})
	found := false
	for _, ext := range spec.Extensions {
		alpn, ok := ext.(*utls.ALPNExtension)
		if !ok {
			continue
		}
		found = true
		if len(alpn.AlpnProtocols) != 1 || alpn.AlpnProtocols[0] != "http/1.1" {
			t.Fatalf("alpn = %v", alpn.AlpnProtocols)
		}
	}
	if !found {
		t.Fatal("alpn extension is missing")
	}
}

// ALPN の指定が無いときは、借りた並びをそのまま使う。
func TestSetALPNAppendsWhenMissing(t *testing.T) {
	spec := utls.ClientHelloSpec{TLSVersMin: utls.VersionTLS12, TLSVersMax: utls.VersionTLS13}
	setALPN(&spec, []string{"h2", "http/1.1"})
	if len(spec.Extensions) != 1 {
		t.Fatalf("extensions = %d", len(spec.Extensions))
	}
}
