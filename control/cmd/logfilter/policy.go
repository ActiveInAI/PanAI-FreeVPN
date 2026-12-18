package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
)

var invalid = errors.New("log policy unavailable")
var request = regexp.MustCompile(`"(?:GET|HEAD|POST|PUT|PATCH|DELETE) (\S+) HTTP/`)
var urlFile = regexp.MustCompile(`^/([A-Za-z0-9_-]{4,128}(?:\.json)?)(?:\?[^ ]*)?$`)
var email = regexp.MustCompile(`\bemail:\s*(\S+)`)

type stream struct{ Pipe, Sink, Kind string }
type policy struct {
	Aliases, Groups []string
	Config          string `json:"xray_config"`
	Directory       string `json:"sub_dir"`
	Streams         []stream
}
type filter struct {
	path        string
	policy      policy
	names       *regexp.Regexp
	state, node os.FileInfo
}

func inspect(p string, private bool) (os.FileInfo, error) {
	s, e := os.Lstat(p)
	if e != nil || !s.Mode().IsRegular() || s.Size() > 16<<20 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || s.Mode().Perm()&0022 != 0 || private && s.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	return s, nil
}
func same(a, b os.FileInfo) bool {
	return a == nil && b == nil || a != nil && b != nil && os.SameFile(a, b) && a.ModTime() == b.ModTime() && a.Size() == b.Size() && a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}
func (f *filter) refresh() error {
	state, e := inspect(f.path, true)
	if e != nil {
		return e
	}
	var node os.FileInfo
	if same(state, f.state) {
		if f.policy.Config != "" {
			node, e = inspect(f.policy.Config, false)
			if e != nil {
				return e
			}
		}
		if same(node, f.node) {
			return nil
		}
	}
	b, e := os.ReadFile(f.path)
	var p policy
	if e != nil || json.Unmarshal(b, &p) != nil || len(p.Streams) == 0 || f.state != nil && !reflect.DeepEqual(p.Streams, f.policy.Streams) {
		return invalid
	}
	var names []string
	for _, a := range p.Aliases {
		if a != "" {
			names = append(names, regexp.QuoteMeta(a))
		}
	}
	if p.Config != "" {
		node, e = inspect(p.Config, false)
		if e != nil {
			return e
		}
		raw, e := os.ReadFile(p.Config)
		if e != nil {
			return e
		}
		var conf struct {
			Inbounds []struct {
				Settings struct{ Clients []struct{ ID, Email string } }
			}
		}
		if json.Unmarshal(raw, &conf) != nil || len(conf.Inbounds) == 0 {
			return invalid
		}
		for _, ib := range conf.Inbounds {
			for _, c := range ib.Settings.Clients {
				if privateGroup(c.Email, p.Groups) {
					for _, v := range []string{c.ID, c.Email} {
						if v != "" {
							names = append(names, regexp.QuoteMeta(v))
						}
					}
				}
			}
		}
		after, e := inspect(p.Config, false)
		if e != nil || !same(node, after) {
			return invalid
		}
	}
	final, e := inspect(f.path, true)
	if e != nil || !same(state, final) || len(names) == 0 {
		return invalid
	}
	re, e := regexp.Compile("(^|[^A-Za-z0-9_-])(?:" + strings.Join(names, "|") + ")([^A-Za-z0-9_-]|$)")
	if e != nil {
		return invalid
	}
	f.policy = p
	f.names = re
	f.state = state
	f.node = node
	return nil
}
func privateGroup(name string, groups []string) bool {
	for _, g := range groups {
		if strings.HasPrefix(name, g) {
			return true
		}
	}
	return false
}
func (f *filter) privateURI(raw string) bool {
	uri, e := url.PathUnescape(raw)
	if e != nil || f.names.MatchString(uri) {
		return true
	}
	if f.policy.Directory == "" {
		return false
	}
	match := urlFile.FindStringSubmatch(uri)
	if match == nil {
		return false
	}
	path := filepath.Join(f.policy.Directory, match[1])
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return true
	}
	b, e := os.ReadFile(path)
	if e != nil || f.names.Match(b) {
		return true
	}
	next, e := os.Lstat(path)
	if e != nil || !same(info, next) {
		return true
	}
	if strings.HasSuffix(path, ".json") {
		return !json.Valid(b)
	}
	value, e := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(b), nil)))
	return e != nil || f.names.Match(value)
}
func (f *filter) private(line []byte, kind string) bool {
	if f.names.Match(line) {
		return true
	}
	if kind == "nginx_access" || kind == "nginx_error" {
		if m := request.FindSubmatch(line); m != nil && f.privateURI(string(m[1])) {
			return true
		}
	}
	if m := email.FindSubmatch(line); m != nil {
		return privateGroup(string(m[1]), f.policy.Groups)
	}
	return false
}
