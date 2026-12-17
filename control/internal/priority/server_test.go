package priority

import (
	"strings"
	"testing"
)

func TestInbound(t *testing.T) {
	const input = `{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"id","email":"a"}],"decryption":"fixture"},"streamSettings":{"network":"tcp","security":"reality","sockopt":{"acceptProxyProtocol":true},"rawSettings":{"acceptProxyProtocol":true},"realitySettings":{"privateKey":"fixture","shortIds":["ab"]}}},{"tag":"vless-h3","protocol":"vless","settings":{"clients":[{"id":"id","email":"a"}],"decryption":"fixture"},"streamSettings":{"network":"xhttp","security":"tls"}}]}`
	b, e := Inbound([]byte(input))
	if e != nil || strings.Contains(string(b), "acceptProxyProtocol") || !strings.Contains(string(b), Flow) {
		t.Fatal("bad listener")
	}
	for _, k := range []string{"id", "fixture", "reality"} {
		if _, e = Inbound([]byte(strings.Replace(input, k, "wrong", 1))); e == nil {
			t.Fatal("accepted mismatched transport")
		}
	}
}
