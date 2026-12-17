package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

func ssh(ctx context.Context, conf, node, cmd string) *exec.Cmd {
	return exec.CommandContext(ctx, "ssh", "-T", "-F", conf, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1", "vpnrepair-"+node, cmd)
}
func restore(ctx context.Context, dir string, enc []byte) (summary, error) {
	cmd := exec.CommandContext(ctx, "gpg", "--homedir", dir, "--no-options", "--batch", "--no-auto-key-retrieve", "--decrypt")
	cmd.Stdin = bytes.NewReader(enc)
	raw, e := cmd.Output()
	if e != nil {
		return summary{}, invalid
	}
	defer clear(raw)
	r, e := verify(raw)
	if e != nil {
		return summary{}, e
	}
	// Preserve the syntax gate until no Python artifacts remain in a restore set.
	if e = checkLegacy(ctx, raw); e != nil {
		return summary{}, e
	}
	return r, nil
}

var archiveName = regexp.MustCompile(`^panel-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}\.tar\.gz\.gpg$`)

func marker(name string) string { return strings.TrimSuffix(name, ".gpg") + ".verified" }
func expire(dir string, now time.Time) error {
	files, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() > files[j].Name() })
	count := 0
	for _, f := range files {
		if !archiveName.MatchString(f.Name()) {
			continue
		}
		name := filepath.Join(dir, f.Name())
		m := marker(name)
		s, e := f.Info()
		if e != nil || !s.Mode().IsRegular() || !secure(name, 0077) || !secure(m, 0077) {
			continue
		}
		a, e := regular(m)
		var r summary
		if e != nil || json.Unmarshal(a, &r) != nil || r.SHA == "" {
			continue
		}
		b, e := regular(name)
		if e != nil || digest(b) != r.SHA {
			continue
		}
		count++
		if count > 2 && s.ModTime().Before(now.Add(-7*24*time.Hour)) {
			live, e := os.Lstat(name)
			if e != nil || !os.SameFile(live, s) {
				return invalid
			}
			if os.Remove(name) != nil || os.Remove(m) != nil {
				return invalid
			}
		}
	}
	return nil
}
func save(name string, b []byte) error {
	f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return invalid
	}
	return nil
}
func run(ctx context.Context, conf, check string) (summary, error) {
	var result summary
	home, e := os.UserHomeDir()
	if e != nil || !filepath.IsAbs(conf) {
		return result, invalid
	}
	keys := filepath.Join(home, ".local/share/panai-fleet-recovery")
	root := filepath.Join(home, ".local/state/panai-panel-backups")
	if os.MkdirAll(root, 0700) != nil || !secure(conf, 0077) || !secure(keys, 0077) || !secure(root, 0077) {
		return result, invalid
	}
	f, e := os.OpenFile(root+"/backup.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return result, e
	}
	f.Close()
	lock, e := lockFile(root + "/backup.lock")
	if e != nil {
		return result, e
	}
	defer lock.Close()
	if check != "" {
		b, e := regular(check)
		if e != nil {
			return result, e
		}
		return restore(ctx, keys, b)
	}
	public, e := regular(keys + "/recipient.gpg")
	if e != nil {
		return result, e
	}
	var active string
	for _, node := range []string{"iad", "lax"} {
		c := ssh(ctx, conf, node, "test ! -e /root/a1-standby/PRIMARY_FENCED && systemctl is-active --quiet panai-panel-api")
		if err := c.Run(); err != nil {
			if c.ProcessState == nil || c.ProcessState.ExitCode() != 1 {
				return result, invalid
			}
			continue
		}
		if active != "" {
			return result, invalid
		}
		active = node
	}
	if active == "" {
		return result, invalid
	}
	cmd := ssh(ctx, conf, active, "timeout 150 /usr/local/libexec/panai-panelbackup --snapshot")
	cmd.Stdin = bytes.NewReader(public)
	enc, e := cmd.Output()
	if e != nil || len(enc) == 0 || len(enc) >= 128<<20 {
		return result, invalid
	}
	now := time.Now().UTC()
	var seed [16]byte
	rand.Read(seed[:])
	op := hex.EncodeToString(seed[:])
	dest := filepath.Join(root, "panel-"+now.Format("20060102-150405")+"-"+op+".tar.gz.gpg")
	if e = save(dest, enc); e != nil {
		return result, e
	}
	b, e := regular(dest)
	if e != nil || !bytes.Equal(b, enc) {
		return result, invalid
	}
	result, e = restore(ctx, keys, b)
	if e != nil {
		return result, e
	}
	result.At = now.Format(time.RFC3339)
	result.Operation = op
	result.SHA = digest(b)
	result.Source = active
	rec, _ := json.Marshal(result)
	if save(marker(dest), rec) != nil {
		return result, invalid
	}
	return result, expire(root, now)
}
func main() {
	syscall.Umask(0077)
	snapshot := flag.Bool("snapshot", false, "send encrypted snapshot")
	conf := flag.String("ssh-config", "", "management SSH configuration")
	check := flag.String("verify", "", "verify existing encrypted archive")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 260*time.Second)
	defer cancel()
	if *snapshot {
		if e := encrypt(ctx); e != nil {
			fmt.Fprintln(os.Stderr, "panel snapshot refused")
			os.Exit(1)
		}
		return
	}
	r, e := run(ctx, *conf, *check)
	if e != nil {
		fmt.Fprintln(os.Stderr, "panel backup verification failed")
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(r)
}
