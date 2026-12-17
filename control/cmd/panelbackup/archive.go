package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
)

var invalid = errors.New("invalid panel backup")
var sid = regexp.MustCompile(`^u[0-9a-f]{8,32}$`)

const config = "etc/panai-panel/"
const panel = "opt/panai-panel/"
const metadata = panel + ".panai-deployment.json"

type deployment struct {
	Revision string
	Files    map[string]string
}
type summary struct {
	Files     int    `json:"files"`
	Accounts  int    `json:"accounts"`
	Pairs     int    `json:"pairs"`
	Revision  string `json:"revision"`
	Source    string `json:"source,omitempty"`
	SHA       string `json:"sha256,omitempty"`
	At        string `json:"at,omitempty"`
	Operation string `json:"operation,omitempty"`
}

func digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func safe(n string) bool {
	return n != "" && n != "." && !path.IsAbs(n) && path.Clean(n) == n && n != ".." && !strings.HasPrefix(n, "../")
}
func pack(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	sums := map[string]string{}
	names := []string{}
	for n, b := range files {
		if !safe(n) || n == "manifest.json" {
			return nil, invalid
		}
		names = append(names, n)
		sums[n] = digest(b)
	}
	sort.Strings(names)
	for _, n := range append(names, "manifest.json") {
		b := files[n]
		if n == "manifest.json" {
			b, _ = json.Marshal(sums)
		}
		if tw.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg}) != nil {
			return nil, invalid
		}
		if _, e := tw.Write(b); e != nil {
			return nil, e
		}
	}
	if tw.Close() != nil || gz.Close() != nil {
		return nil, invalid
	}
	return buf.Bytes(), nil
}
func verify(raw []byte) (summary, error) {
	var result summary
	gz, e := gzip.NewReader(bytes.NewReader(raw))
	if e != nil {
		return result, e
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: gz, N: 512 << 20}
	tr := tar.NewReader(limit)
	files := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil || !safe(h.Name) || h.Typeflag != tar.TypeReg || h.Size > 128<<20 || len(files) > 20000 {
			return result, invalid
		}
		if _, ok := files[h.Name]; ok {
			return result, invalid
		}
		b, e := io.ReadAll(tr)
		if e != nil || int64(len(b)) != h.Size {
			return result, invalid
		}
		files[h.Name] = b
	}
	if _, e = io.Copy(io.Discard, limit); e != nil || limit.N == 0 {
		return result, invalid
	}
	var sums map[string]string
	if json.Unmarshal(files["manifest.json"], &sums) != nil {
		return result, invalid
	}
	delete(files, "manifest.json")
	if len(sums) != len(files) {
		return result, invalid
	}
	for n, b := range files {
		if sums[n] != digest(b) {
			return result, invalid
		}
	}
	var meta deployment
	var cfg struct{ Nodes []json.RawMessage }
	var roster map[string]struct {
		SubID    string
		Enable   *bool
		Disabled bool `json:"quota_disabled"`
	}
	if json.Unmarshal(files[metadata], &meta) != nil || len(meta.Revision) < 12 || len(meta.Files) == 0 ||
		json.Unmarshal(files[config+"config.json"], &cfg) != nil || len(cfg.Nodes) == 0 ||
		json.Unmarshal(files[config+"roster.json"], &roster) != nil || len(roster) == 0 {
		return result, invalid
	}
	for n, h := range meta.Files {
		if !safe(n) || len(h) != 64 || sums[panel+n] != h {
			return result, invalid
		}
	}
	for uid, m := range roster {
		if m.SubID == "" || m.Enable != nil && !*m.Enable || m.Disabled {
			continue
		}
		if !sid.MatchString(m.SubID) {
			return result, invalid
		}
		name := "var/www/sub/" + m.SubID
		links, e := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(files[name])))
		if e != nil || len(links) == 0 {
			return result, invalid
		}
		for _, link := range strings.Split(strings.TrimSpace(string(links)), "\n") {
			if !strings.HasPrefix(link, "vless://"+uid+"@") {
				return result, invalid
			}
		}
		var profile struct {
			Outbounds []struct {
				Protocol string
				Settings struct {
					Vnext []struct{ Users []struct{ ID string } }
				}
			}
		}
		if json.Unmarshal(files[name+".json"], &profile) != nil {
			return result, invalid
		}
		count := 0
		for _, o := range profile.Outbounds {
			if o.Protocol != "vless" {
				continue
			}
			peers := o.Settings.Vnext
			if len(peers) != 1 || len(peers[0].Users) != 1 || peers[0].Users[0].ID != uid {
				return result, invalid
			}
			count++
		}
		if count == 0 {
			return result, invalid
		}
		result.Pairs++
	}
	result.Revision = meta.Revision[:12]
	result.Accounts = len(roster)
	result.Files = len(files)
	return result, nil
}

// Verify only legacy Python syntax. Never import or run archived files.
func checkLegacy(ctx context.Context, raw []byte) error {
	gz, e := gzip.NewReader(bytes.NewReader(raw))
	if e != nil {
		return e
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var files [][]byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if strings.HasSuffix(h.Name, ".py") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			files = append(files, data)
		}
	}
	if len(files) == 0 {
		return nil
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	b, e := json.Marshal(files)
	if e != nil {
		return e
	}
	c := exec.CommandContext(ctx, home+"/.venvs/ai/bin/python", "-IB", "-c", "import json,base64,sys; [compile(base64.b64decode(b,validate=True),'<legacy>', 'exec') for b in json.load(sys.stdin)]")
	c.Stdin = bytes.NewReader(b)
	return c.Run()
}
