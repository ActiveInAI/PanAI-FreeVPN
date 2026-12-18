package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestIsolatedXrayQuota(t *testing.T) {
	path, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray unavailable")
	}
	dir := t.TempDir()
	s := fixture()
	s.Xray = path
	type M = map[string]any
	var listeners []net.Listener
	port := func() int {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		listeners = append(listeners, l)
		return l.Addr().(*net.TCPAddr).Port
	}
	s.API = fmt.Sprintf("127.0.0.1:%d", port())
	ids := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"}
	cfg := config{}
	var in []M
	for _, tag := range s.Inbounds {
		entry := group{Tag: tag, Protocol: "vless", Listen: "127.0.0.1", Port: port()}
		entry.Settings.Decryption = "none"
		for i, name := range []string{"full-001", "limited-002"} {
			c := user{ID: ids[i], Email: name}
			if tag == "vless-vision" {
				c.Flow = "xtls-rprx-vision"
			}
			entry.Settings.Clients = append(entry.Settings.Clients, c)
		}
		cfg.Inbounds = append(cfg.Inbounds, entry)
		in = append(in, M{"tag": tag, "listen": "127.0.0.1", "port": entry.Port, "protocol": "vless", "settings": entry.Settings})
	}
	raw, _ := json.Marshal(M{"log": M{"loglevel": "none"}, "api": M{"tag": "api", "listen": s.API, "services": []string{"HandlerService"}}, "inbounds": in, "outbounds": []M{{"protocol": "blackhole"}}})
	f := dir + "/config.json"
	if os.WriteFile(f, raw, 0600) != nil {
		t.Fatal("config")
	}
	for _, l := range listeners {
		l.Close()
	}
	cmd := exec.Command(path, "run", "-c", f)
	if cmd.Start() != nil {
		t.Fatal("start")
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", s.API, time.Millisecond*100)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("startup")
		}
		time.Sleep(time.Millisecond * 50)
	}
	for _, level := range []int{0, 1, 1, 2, 1, 0} {
		if err = s.apply(cfg, level, false, dir); err != nil {
			t.Fatalf("level %d: %v", level, err)
		}
		if err = s.apply(cfg, level, true, dir); err != nil {
			t.Fatal("readback")
		}
	}
}
