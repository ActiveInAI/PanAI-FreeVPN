// Back up each database separately. The SSH stream is encrypted before it reaches disk.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var failed = errors.New("backup verification failed")
var archive = regexp.MustCompile(`^(iad|lax)-[0-9]{8}-[0-9]{6}-[0-9a-f]{64}\.dump\.gpg$`)

func verify(ctx context.Context, keys string, encrypted []byte) error {
	gpg := exec.CommandContext(ctx, "gpg", "--no-options", "--homedir", keys, "--batch", "--no-auto-key-retrieve", "--decrypt")
	gpg.Stdin = bytes.NewReader(encrypted)
	raw, e := gpg.Output()
	if e != nil {
		return failed
	}
	defer clear(raw)
	if len(raw) < 1024 || !bytes.HasPrefix(raw, []byte("PGDMP")) {
		return failed
	}
	toc := exec.CommandContext(ctx, "pg_restore", "--list")
	toc.Stdin = bytes.NewReader(raw)
	out, e := toc.Output()
	if e != nil {
		return failed
	}
	for _, table := range []string{"public panel_passkeys", "public traffic_daily", "roster accounts"} {
		if !bytes.Contains(out, []byte("TABLE DATA "+table+" ")) {
			return failed
		}
	}
	read := exec.CommandContext(ctx, "pg_restore", "--file=-")
	read.Stdin = bytes.NewReader(raw)
	return read.Run()
}
func prune(ctx context.Context, root, node string, now time.Time, check func(context.Context, []byte) error) error {
	files, e := os.ReadDir(root)
	if e != nil {
		return e
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() > files[j].Name() })
	valid := 0
	for _, f := range files {
		name := f.Name()
		if !strings.HasPrefix(name, node+"-") || !archive.MatchString(name) || !f.Type().IsRegular() {
			continue
		}
		info, e := f.Info()
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			continue
		}
		path := filepath.Join(root, name)
		data, e := os.ReadFile(path)
		if e != nil || !strings.HasSuffix(name, fmt.Sprintf("-%x.dump.gpg", sha256.Sum256(data))) || check(ctx, data) != nil {
			continue
		}
		valid++
		if valid > 2 && info.ModTime().Before(now.Add(-7*24*time.Hour)) {
			current, e := os.Lstat(path)
			if e != nil || !os.SameFile(info, current) {
				return failed
			}
			if e = os.Remove(path); e != nil {
				return e
			}
		}
	}
	return ctx.Err()
}
func backup(ctx context.Context, node, config, root, keys string) error {
	host, socket := selectSource(ctx, config, node)
	ssh := remote(ctx, config, host, "timeout 75 runuser -u postgres -- pg_dump -Fc --no-password"+socket+" panai_shadow")
	if node == "iad" {
		if socket != "" {
			fmt.Println("iad: verified streaming replica selected")
		} else {
			fmt.Println("iad: primary selected; replica not confirmed")
		}
	}
	in, e := ssh.StdoutPipe()
	if e != nil {
		return e
	}
	gpg := exec.CommandContext(ctx, "gpg", "--homedir", keys, "--batch", "--no-options", "--compress-algo", "none", "--recipient-file", filepath.Join(keys, "recipient.gpg"), "--encrypt", "--output", "-")
	gpg.Stdin = io.LimitReader(in, 256<<20)
	if e = ssh.Start(); e != nil {
		return e
	}
	data, e := gpg.Output()
	in.Close()
	if ssh.Wait() != nil || e != nil || len(data) >= 256<<20 {
		return failed
	}
	now := time.Now().UTC()
	name := fmt.Sprintf("%s-%s-%x.dump.gpg", node, now.Format("20060102-150405"), sha256.Sum256(data))
	path := filepath.Join(root, name)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return failed
	}
	again, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(again, data) || verify(ctx, keys, again) != nil {
		return failed
	}
	return prune(ctx, root, node, now, func(c context.Context, b []byte) error { return verify(c, keys, b) })
}
func main() {
	config := flag.String("ssh-config", "", "management SSH configuration")
	flag.Parse()
	home, e := os.UserHomeDir()
	if e != nil || !filepath.IsAbs(*config) {
		os.Exit(2)
	}
	keys := filepath.Join(home, ".local/share/panai-fleet-recovery")
	root := filepath.Join(home, ".local/state/panai-postgres-backups")
	if os.MkdirAll(root, 0700) != nil {
		os.Exit(1)
	}
	for _, p := range []string{keys, root, filepath.Join(keys, "recipient.gpg"), *config} {
		s, err := os.Lstat(p)
		if err != nil || s.Mode()&os.ModeSymlink != 0 || s.Mode().Perm()&0077 != 0 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			os.Exit(1)
		}
	}
	lock, e := os.OpenFile(filepath.Join(root, "backup.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		os.Exit(1)
	}
	defer lock.Close()
	status := 0
	for _, node := range []string{"iad", "lax"} {
		ctx, cancel := context.WithTimeout(context.Background(), 105*time.Second)
		e = backup(ctx, node, *config, root, keys)
		cancel()
		if e != nil {
			fmt.Println(node, "backup failed")
			status = 1
		} else {
			fmt.Println(node, "encrypted dump verified")
		}
	}
	if status != 0 {
		os.Exit(status)
	}
}
