package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"panai/control/internal/priority"
	"panai/control/internal/quality"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type M = map[string]any

const xray = "/usr/local/bin/xray"

var invalid = errors.New("invalid management configuration")

type account struct {
	ID, Encryption, Flow, Padding string
	Seconds, XorMode              int
}
type outbound struct {
	Tag           string
	ProxySettings struct {
		Type  string `json:"_TypedMessage_"`
		Vnext struct {
			Address string
			Port    int
			User    struct{ Account account }
		}
	}
	SenderSettings struct {
		StreamSettings struct {
			ProtocolName, SecurityType string
			SecuritySettings           []struct {
				PublicKey, ShortID, SpiderY      []byte
				Fingerprint, ServerName, SpiderX string
			}
		}
	}
}
type task struct {
	tag, addr string
	port      int
}

func config(ctx context.Context, inventory map[string]string) ([]task, []byte, error) {
	raw, e := exec.CommandContext(ctx, xray, "api", "lso", "--server=127.0.0.1:10855").Output()
	if e != nil || len(raw) > 1<<20 {
		return nil, nil, invalid
	}
	var live struct{ Outbounds []outbound }
	if json.Unmarshal(raw, &live) != nil {
		return nil, nil, invalid
	}
	byTag := map[string]outbound{}
	for _, o := range live.Outbounds {
		if _, ok := byTag[o.Tag]; ok {
			return nil, nil, invalid
		}
		byTag[o.Tag] = o
	}
	var jobs []task
	var in, out, rules []M
	host := "sub." + inventory["domain"]
	if strings.ContainsAny(host, " /?#:@") || host == "sub." {
		return nil, nil, invalid
	}
	for i, code := range quality.Nodes {
		tcp, h3 := byTag["tcp-"+code], byTag[code]
		peer := tcp.ProxySettings.Vnext
		user := peer.User.Account
		address := inventory[[]string{"iad", "akl", "lax"}[i]]
		stream := tcp.SenderSettings.StreamSettings
		if !reflect.DeepEqual(tcp.ProxySettings, h3.ProxySettings) || !strings.HasSuffix(tcp.ProxySettings.Type, "vless.outbound.Config") ||
			peer.Address != address || net.ParseIP(address) == nil || peer.Port != 443 || len(user.ID) != 36 || user.Flow != "" || user.XorMode != 0 || user.Seconds != 1 || user.Encryption == "none" || user.Encryption == "" ||
			len(stream.SecuritySettings) != 1 || !strings.HasSuffix(stream.SecurityType, "reality.Config") || !strings.HasSuffix(h3.SenderSettings.StreamSettings.SecurityType, "tls.Config") {
			return nil, nil, invalid
		}
		real := stream.SecuritySettings[0]
		if len(real.PublicKey) != 32 || len(real.ShortID) != 8 || real.ServerName == "" {
			return nil, nil, invalid
		}
		for _, v := range real.SpiderY {
			if v != 0 {
				return nil, nil, invalid
			}
		}
		enc := "mlkem768x25519plus.native.0rtt."
		if user.Padding != "" {
			enc += user.Padding + "."
		}
		for _, kind := range quality.Kinds {
			tag := code + "-" + kind
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				return nil, nil, e
			}
			defer l.Close()
			port := l.Addr().(*net.TCPAddr).Port
			jobs = append(jobs, task{tag, address, port})
			in = append(in, M{"tag": tag, "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": M{"auth": "noauth"}})
			rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": tag})
			u := M{"id": user.ID, "encryption": enc + user.Encryption}
			dst := 443
			transport := M{"network": "xhttp", "security": "tls", "tlsSettings": M{"serverName": host, "alpn": []string{"h3"}}, "xhttpSettings": M{"host": host, "path": "/panai-xhttp/", "mode": "packet-up"}}
			if kind == "vision" {
				dst = priority.Port
				u["flow"] = priority.Flow
				transport = M{"network": "raw", "security": "reality", "realitySettings": M{"serverName": real.ServerName, "fingerprint": real.Fingerprint, "publicKey": base64.RawURLEncoding.EncodeToString(real.PublicKey), "shortId": hex.EncodeToString(real.ShortID), "spiderX": real.SpiderX}}
			}
			out = append(out, M{"tag": tag, "protocol": "vless", "settings": M{"vnext": []M{{"address": address, "port": dst, "users": []M{u}}}}, "streamSettings": transport})
		}
	}
	b, e := json.Marshal(M{"inbounds": in, "outbounds": out, "log": M{"loglevel": "none", "access": "none", "error": "none"}, "routing": M{"rules": rules}})
	return jobs, b, e
}
func (j task) measure(ctx context.Context) quality.Sample {
	var s quality.Sample
	var total float64
	for i, url := range []string{"https://www.gstatic.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace"} {
		b, e := exec.CommandContext(ctx, "curl", "-q", "-4fsS", "--max-time", "7", "--max-filesize", "8192", "--noproxy", "", "--socks5-hostname", "127.0.0.1:"+strconv.Itoa(j.port), "-w", "\\n%{http_code} %{time_starttransfer}", url).Output()
		if e != nil {
			continue
		}
		last := bytes.LastIndexByte(b, '\n')
		if last < 0 {
			continue
		}
		fields := strings.Fields(string(b[last+1:]))
		if len(fields) != 2 || fields[0] != []string{"204", "200"}[i] {
			continue
		}
		if i == 1 && !strings.Contains("\n"+string(b[:last])+"\n", "\nip="+j.addr+"\n") {
			continue
		}
		v, e := strconv.ParseFloat(fields[1], 64)
		if e != nil || v < 0 || v > 7 {
			continue
		}
		total += v
		s.Targets++
	}
	if s.Targets == 2 {
		v := int(math.Round(total * 500))
		s.OK = true
		s.MS = &v
	}
	return s
}
func replace(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".quality-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return invalid
	}
	return os.Rename(f.Name(), path)
}
func run(ctx context.Context) error {
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	dir := filepath.Join(home, ".local/state/panai-fleet")
	inv := filepath.Join(dir, "quality-targets.json")
	for _, p := range []string{dir, inv} {
		s, e := os.Lstat(p)
		if e != nil || s.Mode().Perm()&0077 != 0 || s.Mode()&os.ModeSymlink != 0 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			return invalid
		}
	}
	lock, e := os.OpenFile(filepath.Join(dir, "quality.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	var inventory map[string]string
	b, e := os.ReadFile(inv)
	if e != nil || json.Unmarshal(b, &inventory) != nil {
		return invalid
	}
	jobs, payload, e := config(ctx, inventory)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, xray, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(payload)
	if e = cmd.Start(); e != nil {
		return e
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(850 * time.Millisecond)
	var wg sync.WaitGroup
	var mu sync.Mutex
	samples := map[string]quality.Sample{}
	for _, j := range jobs {
		wg.Go(func() { sample := j.measure(ctx); mu.Lock(); samples[j.tag] = sample; mu.Unlock() })
	}
	wg.Wait()
	if cmd.Process.Signal(syscall.Signal(0)) != nil || ctx.Err() != nil {
		return invalid
	}
	var h quality.History
	history := filepath.Join(dir, "vision-history.json")
	b, e = os.ReadFile(history)
	if !os.IsNotExist(e) && (e != nil || json.Unmarshal(b, &h) != nil) {
		return invalid
	}
	now := time.Now()
	r := h.Summarize(samples, now.Unix())
	if e = r.Check(now); e != nil {
		return e
	}
	out, _ := json.Marshal(r)
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		for _, row := range r.Rows {
			fmt.Println(row.Code, row.Transport, row.OK, row.Targets)
		}
		return nil
	}
	if len(os.Args) != 2 || !filepath.IsAbs(os.Args[1]) {
		return invalid
	}
	store, _ := json.Marshal(h)
	if replace(history, store) != nil || replace(filepath.Join(dir, "quality.json"), out) != nil {
		return invalid
	}
	for _, node := range []string{"iad", "lax"} {
		cmd := exec.CommandContext(ctx, "ssh", "-T", "-F", os.Args[1], "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8", "vpnrepair-"+node, "timeout 12 runuser -u panai_shadow -- psql -Xqtw -d panai_shadow -v ON_ERROR_STOP=1")
		// Only a validated aggregate leaves the machine. Hex encoding keeps the SQL fixed.
		cmd.Stdin = strings.NewReader("INSERT INTO public.path_quality(id,report) VALUES (1,convert_from(decode('" + hex.EncodeToString(out) + "','hex'),'UTF8')::jsonb) ON CONFLICT(id) DO UPDATE SET report=excluded.report WHERE (path_quality.report->>'at')::bigint < (excluded.report->>'at')::bigint;")
		if e = cmd.Run(); e != nil {
			return e
		}
	}
	return nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	if run(ctx) != nil {
		fmt.Fprintln(os.Stderr, "quality collection failed")
		os.Exit(1)
	}
}
