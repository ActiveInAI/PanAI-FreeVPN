package priority

import "encoding/json"

const Port = 10443
const Tag = "vless-vision"

// Inbound derives the direct RAW listener from the verified REALITY configuration.
// Do not accept PROXY headers on a public socket.
func Inbound(raw []byte) ([]byte, error) {
	var cfg Object
	if json.Unmarshal(raw, &cfg) != nil {
		return nil, invalid
	}
	var main, h3 Object
	for _, v := range array(cfg["inbounds"]) {
		ib := object(v)
		if ib["protocol"] != "vless" {
			continue
		}
		switch ib["tag"] {
		case "vless-in":
			if main != nil {
				return nil, invalid
			}
			main = ib
		case "vless-h3":
			if h3 != nil {
				return nil, invalid
			}
			h3 = ib
		default:
			return nil, invalid
		}
	}
	stream := object(main["streamSettings"])
	rs := object(stream["realitySettings"])
	backup := object(h3["streamSettings"])
	if stream["security"] != "reality" || stream["network"] != "tcp" || field(rs, "privateKey") == "" || len(array(rs["shortIds"])) == 0 || backup["network"] != "xhttp" || backup["security"] != "tls" {
		return nil, invalid
	}
	settings := object(main["settings"])
	clients := array(settings["clients"])
	if len(clients) == 0 || field(settings, "decryption") == "" || !same(settings, object(h3["settings"])) {
		return nil, invalid
	}
	ids, aliases := map[string]bool{}, map[string]bool{}
	for _, x := range clients {
		u := object(x)
		id, alias := field(u, "id"), field(u, "email")
		if id == "" || alias == "" || ids[id] || aliases[alias] || u["flow"] != nil {
			return nil, invalid
		}
		ids[id], aliases[alias] = true, true
		u["flow"] = Flow
	}
	for _, f := range []string{"rawSettings", "tcpSettings"} {
		for k := range object(stream[f]) {
			if k != "acceptProxyProtocol" {
				return nil, invalid
			}
		}
		delete(stream, f)
	}
	delete(object(stream["sockopt"]), "acceptProxyProtocol")
	stream["network"] = "raw"
	main["listen"] = "0.0.0.0"
	main["port"] = Port
	main["tag"] = Tag
	return json.Marshal(Object{"inbounds": []Object{main}})
}
func same(x, y Object) bool {
	a, _ := json.Marshal(x)
	b, _ := json.Marshal(y)
	return string(a) == string(b)
}
