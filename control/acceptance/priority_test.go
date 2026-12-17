package acceptance

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"panai/control/internal/priority"
	"sync/atomic"
	"testing"
	"time"
)

// Test the real Xray routing engine with controlled loopback destinations.
// Separate transport tests cover Vision and REALITY handshakes.
func TestPriorityFailover(t *testing.T) {
	x, e := exec.LookPath("xray")
	if e != nil {
		t.Skip("requires xray")
	}
	type M = map[string]any
	var primaryDown, backupDown atomic.Bool
	server := func(name string, down *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if down.Load() {
				h, _, _ := w.(http.Hijacker).Hijack()
				h.Close()
				return
			}
			if name == "primary" {
				time.Sleep(40 * time.Millisecond)
			}
			if r.URL.Path == "/probe" {
				w.WriteHeader(204)
				return
			}
			fmt.Fprint(w, name)
		}))
	}
	a, b := server("primary", &primaryDown), server("backup", &backupDown)
	defer a.Close()
	defer b.Close()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	bal, loop, rule := priority.Tiers([]string{"first"}, []string{"second"})
	out := func(tag string, s *httptest.Server) M {
		return M{"tag": tag, "protocol": "freedom", "settings": M{"redirect": s.Listener.Addr().String(), "finalRules": []M{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}
	}
	config := M{"inbounds": []M{{"listen": "127.0.0.1", "port": port, "protocol": "http", "tag": "test"}}, "outbounds": []M{out("first", a), out("second", b), loop, {"tag": "block", "protocol": "blackhole"}},
		"observatory": M{"probeUrl": "http://127.0.0.1:1/probe", "probeInterval": "1s", "subjectSelector": []string{"first", "second"}, "enableConcurrency": true},
		"routing":     M{"balancers": bal, "rules": []M{rule, {"type": "field", "network": "tcp,udp", "balancerTag": "auto"}}}}
	raw, _ := json.Marshal(config)
	f := t.TempDir() + "/profile.json"
	if os.WriteFile(f, raw, 0600) != nil {
		t.Fatal("fixture")
	}
	cmd := exec.Command(x, "run", "-c", f)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: time.Second}
	read := func() string {
		r, e := client.Get("http://127.0.0.1:1/path")
		if e != nil {
			return ""
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	await := func(want string) {
		t.Helper()
		until := time.Now().Add(9 * time.Second)
		for time.Now().Before(until) {
			if read() == want {
				t.Log(want)
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("did not select %s", want)
	}
	await("primary")
	primaryDown.Store(true)
	await("backup")
	primaryDown.Store(false)
	await("primary")
	primaryDown.Store(true)
	backupDown.Store(true)
	time.Sleep(2300 * time.Millisecond)
	if read() != "" {
		t.Fatal("both down")
	}
	backupDown.Store(false)
	await("backup")
}
