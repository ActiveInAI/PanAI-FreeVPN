package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func secure(p string, mask os.FileMode) bool {
	info, e := os.Lstat(p)
	if e != nil || info.Mode().Perm()&mask != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return false
	}
	real, e := filepath.EvalSymlinks(p)
	return e == nil && real == p
}
func lockFile(p string) (*os.File, error) {
	f, e := os.OpenFile(p, os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if !secure(p, 0077) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, invalid
	}
	return f, nil
}
func regular(p string) ([]byte, error) {
	s, e := os.Lstat(p)
	if e != nil || !s.Mode().IsRegular() || s.Size() > 128<<20 {
		return nil, invalid
	}
	real, e := filepath.EvalSymlinks(p)
	if e != nil || real != p {
		return nil, invalid
	}
	return os.ReadFile(p)
}

// Reproduce the HA policy's sorted scheduler manifest, including inactive symlinks.
func scheduler() (string, error) {
	items := map[string]string{}
	for _, dir := range strings.Fields("/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /etc/systemd/user /run/systemd/system /run/systemd/generator") {
		if _, e := os.Stat(dir); os.IsNotExist(e) {
			items[dir] = "null"
			continue
		}
		e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			s, err := os.Stat(p)
			if err == nil && s.Mode().IsRegular() {
				b, e := os.ReadFile(p)
				if e != nil {
					return e
				}
				items[p] = strconv.Quote(digest(b))
			} else if d.Type()&os.ModeSymlink != 0 {
				dst, e := os.Readlink(p)
				if e != nil {
					return e
				}
				items[p] = strconv.QuoteToASCII("link:" + dst)
			} else if err != nil {
				return err
			}
			return nil
		})
		if e != nil {
			return "", e
		}
	}
	var keys []string
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		lines = append(lines, strconv.QuoteToASCII(k)+": "+items[k])
	}
	return digest([]byte("{" + strings.Join(lines, ", ") + "}")), nil
}

const root = "/root/a1-standby/"
const policyName = config + "ha-writer-policy.json"

type policy struct {
	Schema    int
	Approved  bool
	Cron      string `json:"crontab_sha256"`
	Scheduler string `json:"scheduler_sha256"`
	Config    string `json:"config_sha256"`
	Sources   map[string]string
}

func policyCheck(ctx context.Context) (policy, string, error) {
	var p policy
	for _, path := range []string{root + "PRIMARY_FENCED", root + "MAINTENANCE", "/" + config + "management-pending.json", "/" + config + "ha-state-policy.json"} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return p, "", invalid
		}
	}
	raw, e := regular("/" + policyName)
	if e != nil || !secure("/"+policyName, 0077) || json.Unmarshal(raw, &p) != nil || p.Schema != 1 || !p.Approved {
		return p, "", invalid
	}
	cr, e := exec.CommandContext(ctx, "crontab", "-l").Output()
	if e != nil || digest(cr) != p.Cron {
		return p, "", invalid
	}
	sched, e := scheduler()
	if e != nil || sched != p.Scheduler {
		return p, "", invalid
	}
	cfg, e := regular("/" + config + "config.json")
	if e != nil || digest(cfg) != p.Config {
		return p, "", invalid
	}
	paths, e := filepath.Glob("/" + panel + "*.py")
	if e != nil || len(paths) == 0 {
		return p, "", invalid
	}
	for _, name := range strings.Fields("panai-panel-api.py monthly_quota.py consistency_check.py panai_node_quota.py panai_expiry.py encryption_sentinel.py regenerate_subscriptions.py geo-update.py gen_dashboard.py backup_a1.py panai_ha_gate.py") {
		paths = append(paths, "/"+panel+name)
	}
	for _, name := range paths {
		if p.Sources[name] == "" {
			return p, "", invalid
		}
	}
	for name, h := range p.Sources {
		b, e := regular(name)
		if e != nil || !secure(name, 0022) || digest(b) != h {
			return p, "", invalid
		}
	}
	req, e := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:9009/panel/info/", nil)
	if e != nil {
		return p, "", e
	}
	cli := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := cli.Do(req)
	if e != nil {
		return p, "", e
	}
	defer resp.Body.Close()
	var version struct{ Version string }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&version) != nil || version.Version == "" {
		return p, "", invalid
	}
	return p, digest(raw), nil
}

const states = "roster monthly-usage userstats-snapshot node-params-baseline node-user-traffic node-observed-traffic conn-history conn-offsets sub-audit sub-binding subid-history account-throttle ip-blocklist ip-throttle ip-traffic ip-traffic-last ip-traffic-daily ip-traffic-total expiry-state alert-settings alert-state alert-log feishu-p2p loc-attempts loc-fix loc-invites geo-cache ha-effects panel-shared-config ha-notifications ha-node-status panel-report-readers vpn-domain vision-ports"

func snapshot(ctx context.Context) ([]byte, error) {
	if os.Getuid() != 0 {
		return nil, invalid
	}
	lock, e := lockFile(root + "transition.lock")
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	pol, before, e := policyCheck(ctx)
	if e != nil {
		return nil, e
	}
	names := []string{config + "config.json", policyName, metadata}
	for _, name := range append(strings.Fields(states), "MANUAL_ONLY", "ENFORCEMENT_OFF") {
		file := config + name
		if !strings.HasSuffix(name, "OFF") && !strings.HasSuffix(name, "ONLY") {
			file += ".json"
		}
		if _, e := os.Lstat("/" + file); !os.IsNotExist(e) {
			names = append(names, file)
		}
	}
	for name := range pol.Sources {
		if strings.HasPrefix(name, "/"+panel) {
			names = append(names, name[1:])
		}
	}
	var meta deployment
	b, e := regular("/" + metadata)
	if e != nil || json.Unmarshal(b, &meta) != nil {
		return nil, invalid
	}
	for name := range meta.Files {
		if !safe(name) {
			return nil, invalid
		}
		names = append(names, panel+name)
	}
	entries, e := os.ReadDir("/var/www/sub")
	if e != nil {
		return nil, e
	}
	for _, f := range entries {
		if sid.MatchString(strings.TrimSuffix(f.Name(), ".json")) {
			names = append(names, "var/www/sub/"+f.Name())
		}
	}
	blobs := map[string][]byte{}
	size := 0
	for _, name := range names {
		if _, ok := blobs[name]; ok {
			continue
		}
		raw, e := regular("/" + name)
		if e != nil {
			return nil, e
		}
		size += len(raw)
		if size > 480<<20 {
			return nil, invalid
		}
		blobs[name] = raw
	}
	for name, raw := range blobs {
		other, e := regular("/" + name)
		if e != nil || !bytes.Equal(raw, other) {
			return nil, invalid
		}
	}
	_, after, e := policyCheck(ctx)
	if e != nil || after != before || digest(blobs[policyName]) != before {
		return nil, invalid
	}
	for name, h := range pol.Sources {
		if strings.HasPrefix(name, "/"+panel) && digest(blobs[name[1:]]) != h {
			return nil, invalid
		}
	}
	raw, e := pack(blobs)
	if e != nil {
		return nil, e
	}
	if _, e = verify(raw); e != nil {
		return nil, e
	}
	return raw, nil
}
func encrypt(ctx context.Context) error {
	public, e := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if e != nil || len(public) == 0 || len(public) > 65536 {
		return invalid
	}
	data, e := snapshot(ctx)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp("/dev/shm", "panelrec-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "recipient.gpg")
	if os.WriteFile(file, public, 0600) != nil {
		return invalid
	}
	cmd := exec.CommandContext(ctx, "gpg", "--homedir", dir, "--batch", "--no-options", "--compress-algo", "none", "--recipient-file", file, "--encrypt", "--output", "-")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = os.Stdout
	return cmd.Run()
}
