// Package priority compiles a verified dual-transport profile without enlarging
// the user's node allowlist. A loopback outbound sends only failed primary
// selections through a second balancer, never back to the main rule.
package priority

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

type Object = map[string]any

var invalid = errors.New("unverified transport pair")

const Flow = "xtls-rprx-vision"

func object(v any) Object { o, _ := v.(Object); return o }
func array(v any) []any   { o, _ := v.([]any); return o }
func single(v any) Object {
	x := array(v)
	if len(x) != 1 {
		return nil
	}
	return object(x[0])
}
func field(x Object, k string) string { s, _ := x[k].(string); return s }
func peer(o Object) Object            { return single(object(o["settings"])["vnext"]) }
func Tiers(primary, backup []string) ([]Object, Object, Object) {
	return []Object{
		{"tag": "auto", "selector": primary, "fallbackTag": "retry-xhttp", "strategy": Object{"type": "leastPing"}},
		{"tag": "xhttp-only", "selector": backup, "fallbackTag": "block", "strategy": Object{"type": "leastPing"}},
	}, Object{"tag": "retry-xhttp", "protocol": "loopback", "settings": Object{"inboundTag": "retry-only"}}, Object{"type": "field", "inboundTag": []string{"retry-only"}, "balancerTag": "xhttp-only"}
}
func Compile(source []byte, ports map[string]int) ([]byte, error) {
	var c Object
	dec := json.NewDecoder(bytes.NewReader(source))
	dec.UseNumber()
	if !json.Valid(source) || dec.Decode(&c) != nil || c["remarks"] != "PanAI-FreeVPN-Auto" {
		return nil, invalid
	}
	routes, obs := object(c["routing"]), object(c["observatory"])
	base := single(routes["balancers"])
	rules := array(routes["rules"])
	if base["tag"] != "auto" || len(rules) == 0 || object(rules[len(rules)-1])["balancerTag"] != "auto" || !strings.HasPrefix(field(obs, "probeUrl"), "https://") {
		return nil, invalid
	}
	seen := map[string]Object{}
	var names []string
	for _, v := range array(c["outbounds"]) {
		o := object(v)
		name := field(o, "tag")
		if name == "" || seen[name] != nil {
			return nil, invalid
		}
		seen[name] = o
		if name == "direct" && o["protocol"] == "freedom" || name == "block" && o["protocol"] == "blackhole" {
			continue
		}
		if o["protocol"] != "vless" {
			return nil, invalid
		}
		if !strings.HasPrefix(name, "tcp-") {
			names = append(names, name)
		}
	}
	if len(names) == 0 || len(seen) != 2*len(names)+2 || seen["block"] == nil || seen["direct"] == nil {
		return nil, invalid
	}
	for _, list := range []any{base["selector"], obs["subjectSelector"]} {
		tags := map[string]bool{}
		for _, v := range array(list) {
			s, _ := v.(string)
			if s == "direct" || s == "block" || seen[s] == nil || tags[s] {
				return nil, invalid
			}
			tags[s] = true
		}
		if len(tags) != 2*len(names) {
			return nil, invalid
		}
	}
	var prim, back []string
	var out []Object
	for _, k := range names {
		h, t := seen[k], seen["tcp-"+k]
		p, q := peer(h), peer(t)
		hs, ts := object(h["streamSettings"]), object(t["streamSettings"])
		user := single(q["users"])
		rs := object(ts["realitySettings"])
		port := ports[k]
		if port < 1 || port > 65535 || portString(q["port"]) == port || field(p, "address") == "" || p["address"] != q["address"] || !reflect.DeepEqual(p["users"], q["users"]) || field(user, "id") == "" || field(user, "encryption") == "" || user["flow"] != nil ||
			hs["network"] != "xhttp" || hs["security"] != "tls" || ts["security"] != "reality" || ts["network"] != "tcp" ||
			field(rs, "publicKey") == "" || field(rs, "shortId") == "" || field(rs, "serverName") == "" {
			return nil, invalid
		}
		user["flow"] = Flow
		ts["network"] = "raw"
		q["port"] = port
		t["tag"] = "vision-" + k
		h["tag"] = "xhttp-" + k
		prim = append(prim, field(t, "tag"))
		back = append(back, field(h, "tag"))
		out = append(out, t)
	}
	for _, k := range names {
		out = append(out, seen[k])
	}
	bal, loop, rule := Tiers(prim, back)
	c["outbounds"] = append(out, loop, seen["direct"], seen["block"])
	routes["balancers"] = bal
	routes["rules"] = append([]any{rule}, rules...)
	obs["subjectSelector"] = append(prim, back...)
	obs["probeInterval"] = "15s"
	obs["enableConcurrency"] = true
	return json.Marshal(c)
}
func portString(v any) int { n, _ := v.(json.Number); i, _ := n.Int64(); return int(i) }
