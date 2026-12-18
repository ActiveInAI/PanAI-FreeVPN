package main

import (
	"encoding/json"
	"testing"
	"time"
)

func fixture() settings {
	return settings{3, "eth0", 1000, .75, .85, "rx+tx", "xray.service", "/usr/local/bin/xray", "127.0.0.1:10085", "/usr/local/etc/xray/config.json", []string{"vless-in", "vless-h3", "vless-vision"}, []string{"full"}}
}
func TestMeter(t *testing.T) {
	s := fixture()
	t0 := time.Date(2024, 1, 31, 18, 0, 0, 0, time.UTC)
	m := meter{1, t0.Unix(), 31, 748, "id", 20, 50, t0.Unix() - 200}
	for _, test := range []struct {
		boot         string
		rx, tx, used uint64
		level        int
	}{{"id", 20, 51, 749, 0}, {"id", 21, 51, 750, 1}, {"id", 23, 149, 850, 2}, {"new", 2, 3, 855, 2}, {"new", 1, 5, 861, 2}} {
		var e error
		m, e = m.advance(s, test.rx, test.tx, test.boot, t0.Unix()-20)
		if e != nil || m.Used != test.used || m.level(s) != test.level {
			t.Fatal("delta or threshold")
		}
	}
	m, e := m.advance(s, 11, 6, "new", t0.Unix())
	if e != nil || m.Used != 0 || time.Unix(m.End, 0).UTC().Day() != 29 {
		t.Fatal("short month")
	}
	m, e = m.advance(s, 15, 19, "new", m.End)
	if e != nil || time.Unix(m.End, 0).UTC().Day() != 31 {
		t.Fatal("day drift")
	}
	raw, _ := json.Marshal(m)
	var r meter
	if json.Unmarshal(raw, &r) != nil || r != m {
		t.Fatal("state")
	}
}
func TestThreeListeners(t *testing.T) {
	s := fixture()
	cfg := config{}
	for _, tag := range s.Inbounds {
		ib := group{Tag: tag, Protocol: "vless"}
		ib.Settings.Decryption = "fixture"
		for _, name := range []string{"full-001", "limited-002"} {
			u := user{ID: "fixture-" + name, Email: name}
			if tag == "vless-vision" {
				u.Flow = "xtls-rprx-vision"
			}
			ib.Settings.Clients = append(ib.Settings.Clients, u)
		}
		cfg.Inbounds = append(cfg.Inbounds, ib)
	}
	all, e := s.wanted(cfg, 0)
	if e != nil {
		t.Fatal(e)
	}
	for level := 0; level <= 2; level++ {
		target, e := s.wanted(cfg, level)
		if e != nil {
			t.Fatal(e)
		}
		for _, k := range s.Inbounds {
			d, a, e := delta(all[k], target[k], map[string]string{"full-001": "fixture-full-001", "limited-002": "fixture-limited-002", "unrelated": "untouched"})
			if e != nil || len(a) != 0 || len(d) != level {
				t.Fatal("pause policy")
			}
			for _, v := range d {
				if v == "unrelated" {
					t.Fatal("extraneous account")
				}
			}
			d, a, e = delta(all[k], target[k], map[string]string{})
			if e != nil || len(d) != 0 || len(a) != 2-level {
				t.Fatal("resume policy")
			}
			if _, _, e = delta(all[k], target[k], map[string]string{"full-001": "wrong"}); e == nil {
				t.Fatal("identity mismatch")
			}
		}
	}
	cfg.Inbounds[2].Settings.Clients[0].Flow = ""
	if _, e = s.wanted(cfg, 0); e == nil {
		t.Fatal("missing vision flow")
	}
}
func TestInvalidEmptyResponse(t *testing.T) {
	for _, s := range []string{"null", "[]", "{}{}", "{\"error\":true}", "{\"users\":null}"} {
		if emptyResponse([]byte(s)) {
			t.Fatal("ambiguous API state")
		}
	}
	if !emptyResponse([]byte("{\n}\n")) {
		t.Fatal("omitted protobuf fields")
	}
}
