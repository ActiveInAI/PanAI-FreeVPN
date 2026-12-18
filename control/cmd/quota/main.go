// Linux node traffic meter. The check subcommand never changes state or Xray.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const root = "/var/lib/panai-quota-guard"
const marker = root + "/LIMITED_PAUSED"
const state = root + "/state.json"
const policy = "/etc/panai-quota-guard/settings.json"

var bad = errors.New("quota verification failed")
var iface = regexp.MustCompile(`^[a-zA-Z0-9]+$`)
var suffix = regexp.MustCompile(`-[0-9]+$`)
var uuid = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)

type settings struct {
	Schema    int      `json:"schema"`
	Interface string   `json:"interface"`
	Plan      uint64   `json:"plan_bytes"`
	First     float64  `json:"pause_fraction"`
	Second    float64  `json:"unlimited_pause_fraction"`
	Count     string   `json:"count"`
	Unit      string   `json:"unit"`
	Xray      string   `json:"xray"`
	API       string   `json:"api"`
	Config    string   `json:"xray_config"`
	Inbounds  []string `json:"inbounds"`
	Groups    []string `json:"unlimited_groups"`
}
type meter struct {
	Schema int    `json:"schema"`
	End    int64  `json:"period_end"`
	Day    int    `json:"reset_day"`
	Used   uint64 `json:"used_bytes"`
	Boot   string `json:"boot_id"`
	Rx     uint64 `json:"rx"`
	Tx     uint64 `json:"tx"`
	At     int64  `json:"updated_at"`
}

func unique(names []string) bool {
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || name[0] == '-' || seen[name] {
			return false
		}
		seen[name] = true
	}
	return len(names) > 0
}
func (s settings) valid() bool {
	return s.Schema == 3 && iface.MatchString(s.Interface) && s.Plan > 0 && s.First >= 0.5 && s.First <= s.Second && s.Second < 1 &&
		(s.Count == "rx+tx" || s.Count == "rx" || s.Count == "tx") && s.Unit == "xray.service" && s.Xray == "/usr/local/bin/xray" && s.API == "127.0.0.1:10085" && s.Config == "/usr/local/etc/xray/config.json" && unique(s.Inbounds) && unique(s.Groups)
}
func (m meter) valid() bool {
	return m.Schema == 1 && m.End > 0 && m.Day > 0 && m.Day <= 31 && m.Boot != "" && m.At >= 0
}
func (m meter) advance(s settings, rx, tx uint64, boot string, now int64) (meter, error) {
	if !s.valid() || !m.valid() || boot == "" || now < m.At {
		return m, bad
	}
	x, y := rx, tx
	if m.Boot == boot && rx >= m.Rx && tx >= m.Tx {
		x -= m.Rx
		y -= m.Tx
	}
	if s.Count == "rx" {
		y = 0
	}
	if s.Count == "tx" {
		x = 0
	}
	if x+y < x || m.Used+x+y < m.Used {
		return m, bad
	}
	m.Used += x + y
	for now >= m.End {
		m.Used = 0
		old := time.Unix(m.End, 0).UTC()
		day := min(m.Day, time.Date(old.Year(), old.Month()+2, 0, 0, 0, 0, 0, time.UTC).Day())
		m.End = time.Date(old.Year(), old.Month()+1, day, old.Hour(), old.Minute(), old.Second(), 0, time.UTC).Unix()
	}
	m.Boot, m.Rx, m.Tx, m.At = boot, rx, tx, now
	return m, nil
}
func (m meter) level(s settings) int {
	if m.Used >= uint64(float64(s.Plan)*s.Second) {
		return 2
	}
	if m.Used >= uint64(float64(s.Plan)*s.First) {
		return 1
	}
	return 0
}
func load(file string, dst any, mask os.FileMode, strict bool) error {
	s, e := os.Lstat(file)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&mask != 0 || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Size() > 16<<20 {
		return bad
	}
	raw, e := os.ReadFile(file)
	if e != nil || !json.Valid(raw) {
		return bad
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		d.DisallowUnknownFields()
	}
	return d.Decode(dst)
}
func save(file string, data []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(file), ".meter")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return bad
	}
	return os.Rename(f.Name(), file)
}

type user struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Flow  string `json:"flow,omitempty"`
	Level int    `json:"level,omitempty"`
}
type group struct {
	Listen   string `json:"listen"`
	Port     int    `json:"port"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Settings struct {
		Clients    []user `json:"clients"`
		Decryption string `json:"decryption"`
	} `json:"settings"`
}
type config struct {
	Inbounds []group `json:"inbounds"`
}

func (s settings) wanted(cfg config, level int) (map[string]map[string]user, error) {
	groups := map[string]bool{}
	for _, a := range s.Groups {
		groups[a] = true
	}
	expected := map[string]bool{}
	for _, k := range s.Inbounds {
		expected[k] = true
	}
	out := map[string]map[string]user{}
	known := map[string]string{}
	for _, ib := range cfg.Inbounds {
		if ib.Protocol != "vless" {
			continue
		}
		if !expected[ib.Tag] || ib.Settings.Decryption == "" {
			return nil, bad
		}
		delete(expected, ib.Tag)
		clients := map[string]user{}
		unlimited := 0
		for _, u := range ib.Settings.Clients {
			if u.Email == "" || u.ID == "" || clients[u.Email].ID != "" || uuid.MatchString(u.Email) || strings.HasPrefix(u.Email, "-") {
				return nil, bad
			}
			if (ib.Tag == "vless-vision" && u.Flow != "xtls-rprx-vision") || (ib.Tag != "vless-vision" && u.Flow != "") {
				return nil, bad
			}
			if len(out) > 0 && known[u.Email] != u.ID {
				return nil, bad
			}
			known[u.Email] = u.ID
			clients[u.Email] = u
			if groups[suffix.ReplaceAllString(u.Email, "")] {
				unlimited++
			}
		}
		if unlimited == 0 || unlimited == len(clients) || len(clients) != len(known) {
			return nil, bad
		}
		for email := range clients {
			if level == 2 || level == 1 && !groups[suffix.ReplaceAllString(email, "")] {
				delete(clients, email)
			}
		}
		out[ib.Tag] = clients
	}
	if len(expected) > 0 {
		return nil, bad
	}
	return out, nil
}
func (s settings) call(args ...string) ([]byte, error) {
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
	defer stop()
	return exec.CommandContext(ctx, s.Xray, append([]string{"api", args[0], "--server=" + s.API, "-timeout=30"}, args[1:]...)...).Output()
}
func (s settings) live(tag string) (map[string]string, error) {
	raw, e := s.call("inbounduser", "-tag="+tag)
	var resp struct {
		Users []struct {
			Email   string
			Account struct{ ID, Flow string }
		}
	}
	// Xray protobuf JSON omits the repeated users field and zero count.
	// Require a matching empty count response for the same explicit tag.
	if e == nil && emptyResponse(raw) {
		b, err := s.call("inboundusercount", "-tag="+tag)
		if err != nil || !emptyResponse(b) {
			return nil, bad
		}
		return map[string]string{}, nil
	}
	if e != nil || json.Unmarshal(raw, &resp) != nil || resp.Users == nil {
		return nil, bad
	}
	out := map[string]string{}
	for _, u := range resp.Users {
		if u.Email == "" && u.Account.ID == "" {
			continue
		}
		if u.Email == "" || u.Account.ID == "" || out[u.Email] != "" {
			return nil, bad
		}
		if tag == "vless-vision" && u.Account.Flow != "xtls-rprx-vision" || tag != "vless-vision" && u.Account.Flow != "" {
			return nil, bad
		}
		out[u.Email] = u.Account.ID
	}
	return out, nil
}
func delta(known, wanted map[string]user, live map[string]string) ([]string, []string, error) {
	var del, add []string
	for email, u := range known {
		id := live[email]
		if id != "" && id != u.ID {
			return nil, nil, bad
		}
		if _, ok := wanted[email]; ok {
			if id == "" {
				add = append(add, email)
			}
		} else if id != "" {
			del = append(del, email)
		}
	}
	sort.Strings(add)
	sort.Strings(del)
	return del, add, nil
}
func (s settings) apply(cfg config, level int, check bool, workdir string) error {
	known, e := s.wanted(cfg, 0)
	if e != nil {
		return e
	}
	want, e := s.wanted(cfg, level)
	if e != nil {
		return e
	}
	for _, ib := range cfg.Inbounds {
		if ib.Protocol != "vless" {
			continue
		}
		tag := ib.Tag
		live, e := s.live(tag)
		if e != nil {
			return e
		}
		del, add, e := delta(known[tag], want[tag], live)
		if e != nil {
			return e
		}
		if check {
			if len(del)+len(add) != 0 {
				return bad
			}
			continue
		}
		if len(del) > 0 {
			if _, e = s.call(append([]string{"rmu", "-tag=" + tag}, del...)...); e != nil {
				return e
			}
		}
		if len(add) > 0 {
			ib.Settings.Clients = nil
			for _, name := range add {
				ib.Settings.Clients = append(ib.Settings.Clients, want[tag][name])
			}
			body, _ := json.Marshal(config{Inbounds: []group{ib}})
			f, e := os.CreateTemp(workdir, "users-*.json")
			if e != nil {
				return e
			}
			defer os.Remove(f.Name())
			_, e = f.Write(body)
			if f.Close() != nil || e != nil {
				return bad
			}
			if _, e = s.call("adu", f.Name()); e != nil {
				return e
			}
		}
		after, e := s.live(tag)
		if e != nil {
			return e
		}
		d, a, e := delta(known[tag], want[tag], after)
		if e != nil || len(d)+len(a) > 0 {
			return bad
		}
	}
	return nil
}
func run(check bool) error {
	if os.Getuid() != 0 {
		return bad
	}
	var s settings
	var m meter
	if load(policy, &s, 0022, true) != nil || !s.valid() || load(state, &m, 0077, true) != nil || !m.valid() {
		return bad
	}
	counters := func(name string) (uint64, error) {
		b, e := os.ReadFile("/sys/class/net/" + s.Interface + "/statistics/" + name + "_bytes")
		if e != nil {
			return 0, e
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	rx, e := counters("rx")
	if e != nil {
		return e
	}
	tx, e := counters("tx")
	if e != nil {
		return e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	next, e := m.advance(s, rx, tx, strings.TrimSpace(string(boot)), time.Now().Unix())
	if e != nil {
		return e
	}
	level := next.level(s)
	_, e = os.Lstat(marker)
	if !os.IsNotExist(e) && e != nil {
		return e
	}
	paused := e == nil
	if !check {
		data, _ := json.Marshal(next)
		if save(state, data, 0600) != nil {
			return bad
		}
		if level == 0 && !paused {
			return nil
		}
		if level > 0 {
			status := fmt.Sprintf("level %d: plan quota protection until %s\n", level, time.Unix(next.End, 0).UTC().Format(time.RFC3339))
			if save(marker, []byte(status), 0644) != nil {
				return bad
			}
		}
	}
	var cfg config
	if load(s.Config, &cfg, 0022, false) != nil {
		return bad
	}
	if e = exec.Command("systemctl", "is-active", "--quiet", s.Unit).Run(); e != nil {
		return bad
	}
	if e = s.apply(cfg, level, check, "/run/panai-quota-guard"); e != nil {
		return e
	}
	if check {
		fmt.Printf("verified listeners=%d level=%d\n", len(s.Inbounds), level)
		return nil
	}
	if level == 0 && paused {
		return os.Remove(marker)
	}
	return nil
}
func main() {
	syscall.Umask(0077)
	if len(os.Args) != 2 || os.Args[1] != "tick" && os.Args[1] != "check" || run(os.Args[1] == "check") != nil {
		fmt.Fprintln(os.Stderr, "quota operation failed")
		os.Exit(1)
	}
}
func emptyResponse(raw []byte) bool {
	var obj map[string]json.RawMessage
	return json.Unmarshal(raw, &obj) == nil && obj != nil && len(obj) == 0
}
