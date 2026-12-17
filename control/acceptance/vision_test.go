package acceptance

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestVisionLoopback(t *testing.T) {
	x, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("requires xray")
	}
	get := func(action string) string {
		b, e := exec.Command(x, action).Output()
		if e != nil {
			t.Fatal(action)
		}
		return string(b)
	}
	key := regexp.MustCompile(`:\s*([A-Za-z0-9_-]{43})`).FindAllStringSubmatch(get("x25519"), -1)
	id := strings.TrimSpace(get("uuid"))
	pair := regexp.MustCompile(`"(?:decryption|encryption)"\s*:\s*"([^"]+)"`).FindAllStringSubmatch(get("vlessenc"), -1)
	if len(pair) != 4 || len(key) != 3 {
		t.Fatal("unrecognized Xray output")
	}
	content := bytes.Repeat([]byte("probe"), 52428)
	dst := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(content) }))
	dst.EnableHTTP2 = true
	dst.StartTLS()
	defer dst.Close()
	port := func() int {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	for _, flow := range []string{"", "xtls-rprx-vision"} {
		t.Run("flow-"+flow, func(t *testing.T) {
			srv, cli := port(), port()
			conf := fmt.Sprintf(`{"log":{"loglevel":"warning"},
 "inbounds":[{"tag":"local","protocol":"http","listen":"127.0.0.1","port":%d},
 {"tag":"remote","protocol":"vless","listen":"127.0.0.1","port":%d,"settings":{"decryption":%q,"clients":[{"id":%q,"flow":%q}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"target":%q,"serverNames":["example.com"],"privateKey":%q,"shortIds":["abcd"]}}}],
 "outbounds":[{"tag":"tunnel","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":%q,"flow":%q,"encryption":%q}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"chrome","publicKey":%q,"shortId":"abcd"}}},
 {"tag":"out","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.0/8"]}]}}],
 "routing":{"rules":[{"type":"field","inboundTag":["remote"],"outboundTag":"out"}]}}`, cli, srv, pair[2][1], id, flow, dst.Listener.Addr().String(), key[0][1], srv, id, flow, pair[3][1], key[1][1])
			f := t.TempDir() + "/test.json"
			if os.WriteFile(f, []byte(conf), 0600) != nil {
				t.Fatal("write")
			}
			cmd := exec.Command(x, "run", "-c", f)
			if cmd.Start() != nil {
				t.Fatal("start")
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			addr := fmt.Sprintf("127.0.0.1:%d", cli)
			for i := 0; i < 80; i++ {
				c, e := net.DialTimeout("tcp", addr, time.Millisecond*50)
				if e == nil {
					c.Close()
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			proxy, _ := url.Parse("http://" + addr)
			tr := dst.Client().Transport.(*http.Transport).Clone()
			tr.Proxy = http.ProxyURL(proxy)
			tr.DisableKeepAlives = true
			client := http.Client{Transport: tr, Timeout: 5 * time.Second}
			start := time.Now()
			for i := 0; i < 8; i++ {
				resp, e := client.Get(dst.URL)
				if e != nil {
					t.Fatal(e)
				}
				b, e := io.ReadAll(resp.Body)
				resp.Body.Close()
				if e != nil || !bytes.Equal(b, content) {
					t.Fatal("payload mismatch")
				}
			}
			t.Logf("8 verified TLS responses in %v", time.Since(start))
		})
	}
}
