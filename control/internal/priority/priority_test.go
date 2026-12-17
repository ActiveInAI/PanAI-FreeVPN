package priority

import (
	"encoding/json"
	"strings"
	"testing"
)

func sample() string {
	return `{"remarks":"PanAI-FreeVPN-Auto","outbounds":[
 {"protocol":"vless","tag":"A","settings":{"vnext":[{"address":"node.invalid","port":443,"users":[{"id":"account","encryption":"fixture"}]}]},"streamSettings":{"network":"xhttp","security":"tls"}},
 {"protocol":"vless","tag":"tcp-A","settings":{"vnext":[{"address":"node.invalid","port":443,"users":[{"id":"account","encryption":"fixture"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"sni.invalid","publicKey":"fixture","shortId":"aaaa"}}},
 {"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
 "routing":{"rules":[{"ip":["geoip:private"],"outboundTag":"direct"},{"network":"tcp,udp","balancerTag":"auto"}],"balancers":[{"tag":"auto","selector":["A","tcp-A"],"strategy":{"type":"leastPing"}}]},
 "observatory":{"probeUrl":"https://probe.invalid","subjectSelector":["A","tcp-A"]}}`
}
func TestProfile(t *testing.T) {
	b, e := Compile([]byte(sample()), map[string]int{"A": 10443})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if json.Unmarshal(b, &doc) != nil || doc["remarks"] != "PanAI-FreeVPN-Auto" {
		t.Fatal("profile")
	}
	if strings.Count(string(b), "xtls-rprx-vision") != 1 || !strings.Contains(string(b), "10443") {
		t.Fatal("flow not isolated")
	}
	for _, raw := range []string{strings.Replace(sample(), "account", "other", 1), strings.Replace(sample(), "node.invalid", "other", 1), strings.Replace(sample(), "xhttp", "raw", 1), strings.Replace(sample(), "tcp-A", "B", 1), strings.Replace(sample(), "reality", "none", 1)} {
		if _, e := Compile([]byte(raw), map[string]int{"A": 10443}); e == nil {
			t.Fatal("accepted inconsistent source")
		}
	}
	if _, e := Compile([]byte(sample()), map[string]int{"B": 10443}); e == nil {
		t.Fatal("expanded permissions")
	}
}
