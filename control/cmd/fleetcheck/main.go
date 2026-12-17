// Read-only inspection and download. No upgrade action exists in the timer binary.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const bin = "/usr/local/bin/xray"
const config = "/usr/local/etc/xray/config.json"
const asset = "Xray-linux-64.zip"

var codes = map[string]string{"iad": "USA-IAD-A1", "lax": "USA-LAX-A1", "akl": "NZL-AKL-A1"}
var ports = map[string]string{"iad": "10858", "lax": "10828", "akl": "10848"}
var invalid = errors.New("fleet verification refused")
var version = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3}$`)

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func safe(p string, uid uint32, mask os.FileMode) bool {
	s, e := os.Lstat(p)
	if e != nil || s.Mode().Perm()&mask != 0 || s.Sys().(*syscall.Stat_t).Uid != uid {
		return false
	}
	current, e := filepath.EvalSymlinks(p)
	return e == nil && current == p
}
func read(p string, v any) error {
	b, e := os.ReadFile(p)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func hashFile(p string) string {
	b, e := os.ReadFile(p)
	if e != nil {
		return ""
	}
	return digest(b)
}
func save(p string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(p), ".new-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return invalid
	}
	if e = os.Rename(f.Name(), p); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(p))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func saveJSON(p string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return save(p, b)
}

type nodeStatus struct {
	Status    string `json:"status"`
	Version   string `json:"version,omitempty"`
	Listeners int    `json:"listeners,omitempty"`
	Reason    string `json:"reason,omitempty"`
}
type state struct {
	Node      string
	Guard     string
	Version   string
	Listeners int
}

func inspect(ctx context.Context, alias string) error {
	if os.Getuid() != 0 || codes[alias] == "" {
		return invalid
	}
	root := "/var/lib/panai-" + alias + "-local"
	guard := "/usr/local/lib/panai-" + alias + "/startup_guard.py"
	for _, p := range []string{root, root + "/baseline.json", guard, bin, config} {
		if !safe(p, 0, 0022) {
			return invalid
		}
	}
	lock, e := os.OpenFile(root+"/fleet.lock", os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return invalid
	}
	for _, p := range []string{"fleet-pending", "management-pending.json"} {
		if _, e = os.Lstat(root + "/" + p); !os.IsNotExist(e) {
			return invalid
		}
	}
	var baseline struct {
		Node   string
		Binary string `json:"xray_binary_sha256"`
		Config string `json:"config_sha256"`
	}
	if read(root+"/baseline.json", &baseline) != nil || baseline.Node != codes[alias] || len(baseline.Binary) != 64 || hashFile(config) != baseline.Config || hashFile(bin) != baseline.Binary {
		return invalid
	}
	if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "xray").Run() != nil || exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "panai-development-exit").Run() != nil {
		return invalid
	}
	pid, e := exec.CommandContext(ctx, "systemctl", "show", "xray", "-p", "MainPID", "--value").Output()
	if e != nil || hashFile("/proc/"+strings.TrimSpace(string(pid))+"/exe") != baseline.Binary {
		return invalid
	}
	// Use the installed authoritative startup gate. Its verify action checks all identities.
	if exec.CommandContext(ctx, "/usr/bin/python3", "-IB", guard, "verify").Run() != nil {
		return invalid
	}
	var cfg struct {
		Inbounds []struct{ Protocol, Tag string }
	}
	if read(config, &cfg) != nil {
		return invalid
	}
	want := map[string]bool{"vless-in": true, "vless-h3": true, "vless-vision": true}
	for _, o := range cfg.Inbounds {
		if o.Protocol == "vless" {
			if !want[o.Tag] {
				return invalid
			}
			delete(want, o.Tag)
		}
	}
	if len(want) != 0 {
		return invalid
	}
	out, e := exec.CommandContext(ctx, bin, "version").Output()
	v := strings.Fields(string(out))
	if e != nil || len(v) < 2 || !version.MatchString(v[1]) {
		return invalid
	}
	return json.NewEncoder(os.Stdout).Encode(state{baseline.Node, hashFile(guard), v[1], 3})
}
func check(ctx context.Context, root, conf, alias, addr string) nodeStatus {
	bad := nodeStatus{Status: "unknown", Reason: "身份、出口或运行检查未通过"}
	var reg struct{ Code, Guard, Endpoint string }
	if read(root+"/"+alias+".json", &reg) != nil || reg.Code != codes[alias] || reg.Endpoint != digest([]byte(addr)) || net.ParseIP(addr) == nil {
		return bad
	}
	cmd := exec.CommandContext(ctx, "ssh", "-T", "-F", conf, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1", "vpnrepair-"+alias, "timeout 45 /usr/local/libexec/panai-fleetcheck --node "+alias)
	b, e := cmd.Output()
	var s state
	if e != nil || json.Unmarshal(b, &s) != nil || s.Node != reg.Code || len(s.Guard) != 64 || s.Guard != reg.Guard || !version.MatchString(s.Version) || s.Listeners != 3 {
		return bad
	}
	for _, url := range []string{"https://api.ipify.org", "https://checkip.amazonaws.com"} {
		b, e = exec.CommandContext(ctx, "curl", "-q", "-fsS", "--noproxy", "", "--connect-timeout", "3", "--max-time", "6", "--socks5-hostname", "127.0.0.1:"+ports[alias], "-4", url).Output()
		if e != nil {
			continue
		}
		if !net.ParseIP(strings.TrimSpace(string(b))).Equal(net.ParseIP(addr)) {
			return bad
		}
		return nodeStatus{Status: "verified", Version: s.Version, Listeners: s.Listeners}
	}
	return bad
}

type release struct {
	Version string `json:"version"`
	Archive string `json:"archive"`
	Size    int64  `json:"size"`
	SHA     string `json:"sha"`
}

func latest(ctx context.Context) (release, error) {
	var response struct {
		Draft, Prerelease bool
		Tag               string `json:"tag_name"`
		Assets            []struct {
			Name, Digest string
			Size         int64
		}
	}
	var r release
	b, e := exec.CommandContext(ctx, "gh", "api", "repos/XTLS/Xray-core/releases/latest").Output()
	if e != nil || json.Unmarshal(b, &response) != nil || response.Draft || response.Prerelease || !strings.HasPrefix(response.Tag, "v") {
		return r, invalid
	}
	r.Version = strings.TrimPrefix(response.Tag, "v")
	if !version.MatchString(r.Version) {
		return r, invalid
	}
	for _, a := range response.Assets {
		if a.Name != asset {
			continue
		}
		if r.Archive != "" || !strings.HasPrefix(a.Digest, "sha256:") || a.Size <= 0 || a.Size > 100<<20 {
			return r, invalid
		}
		r.Archive = strings.TrimPrefix(a.Digest, "sha256:")
		r.Size = a.Size
	}
	if _, e := hex.DecodeString(r.Archive); e != nil || len(r.Archive) != 64 {
		return r, invalid
	}
	return r, nil
}
func unpack(raw []byte, r release) ([]byte, error) {
	if int64(len(raw)) != r.Size || digest(raw) != r.Archive {
		return nil, invalid
	}
	z, e := zip.NewReader(bytes.NewReader(raw), r.Size)
	if e != nil {
		return nil, e
	}
	var data []byte
	for _, f := range z.File {
		if f.Name != "xray" {
			continue
		}
		if data != nil || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > 150<<20 {
			return nil, invalid
		}
		rd, e := f.Open()
		if e != nil {
			return nil, e
		}
		data, e = io.ReadAll(io.LimitReader(rd, (150<<20)+1))
		rd.Close()
		if e != nil || uint64(len(data)) != f.UncompressedSize64 {
			return nil, invalid
		}
	}
	if !bytes.HasPrefix(data, []byte("\x7fELF")) {
		return nil, invalid
	}
	return data, nil
}
func download(ctx context.Context, root string, r release) error {
	dir := root + "/" + r.Version
	if e := os.MkdirAll(dir, 0700); e != nil || !safe(dir, uint32(os.Getuid()), 0077) {
		return invalid
	}
	var prev release
	manifest := dir + "/release.json"
	if _, e := os.Lstat(manifest); !os.IsNotExist(e) {
		if read(manifest, &prev) != nil || prev.Version != r.Version || prev.Archive != r.Archive || prev.Size != r.Size || len(prev.SHA) != 64 {
			return invalid
		}
		if safe(dir+"/xray", uint32(os.Getuid()), 0077) && hashFile(dir+"/xray") == prev.SHA {
			return nil
		}
	}
	raw, e := exec.CommandContext(ctx, "curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-filesize", strconv.FormatInt(r.Size, 10), "--max-time", "150", "https://github.com/XTLS/Xray-core/releases/download/v"+r.Version+"/"+asset).Output()
	if e != nil {
		return e
	}
	data, e := unpack(raw, r)
	if e != nil {
		return e
	}
	r.SHA = digest(data)
	if prev.SHA != "" && r.SHA != prev.SHA {
		return invalid
	}
	if save(dir+"/xray", data) != nil {
		return invalid
	}
	return saveJSON(manifest, r)
}
func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		u, _ := strconv.Atoi(x[i])
		v, _ := strconv.Atoi(y[i])
		if u != v {
			return u > v
		}
	}
	return false
}
func scan(ctx context.Context, inventory, conf string, probeOnly bool) error {
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	root := home + "/.local/state/panai-fleet"
	for _, p := range []string{root, inventory, conf} {
		if !safe(p, uint32(os.Getuid()), 0077) {
			return invalid
		}
	}
	lock, e := os.OpenFile(root+"/controller.lock", os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return invalid
	}
	var addresses map[string]string
	if read(inventory, &addresses) != nil {
		return invalid
	}
	rows := map[string]nodeStatus{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for n := range codes {
		wg.Go(func() { s := check(ctx, root, conf, n, addresses[n]); mu.Lock(); rows[n] = s; mu.Unlock() })
	}
	wg.Wait()
	checked := time.Now().Unix()
	status := map[string]any{"checked": checked, "nodes": rows}
	if !probeOnly && saveJSON(root+"/status.json", status) != nil {
		return invalid
	}
	json.NewEncoder(os.Stdout).Encode(status)
	for _, r := range rows {
		if r.Status != "verified" {
			return invalid
		}
	}
	if probeOnly {
		return nil
	}
	info, e := latest(ctx)
	if e != nil {
		return e
	}
	if e = download(ctx, root, info); e != nil {
		return e
	}
	update := false
	for _, r := range rows {
		update = update || newer(info.Version, r.Version)
	}
	if saveJSON(root+"/last-check.json", map[string]any{"checked": checked, "version": info.Version, "update_available": update}) != nil {
		return invalid
	}
	if update {
		exec.CommandContext(ctx, "notify-send", "PanAI-FreeVPN", "已下载 Xray "+info.Version+"，请在节点与升级中心选择版本。").Run()
	}
	return nil
}
func main() {
	syscall.Umask(0077)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	err := invalid
	if len(os.Args) == 3 && os.Args[1] == "--node" {
		err = inspect(ctx, os.Args[2])
	}
	if len(os.Args) == 4 && (os.Args[1] == "check" || os.Args[1] == "probe") {
		err = scan(ctx, os.Args[2], os.Args[3], os.Args[1] == "probe")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "节点检查或下载未通过")
		os.Exit(1)
	}
}
