package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFilterChild(t *testing.T) {
	if os.Getenv("FILTER_FIXTURE") != "child" {
		t.Skip("child only")
	}
	if run("policy.json", false) != nil {
		os.Exit(24)
	}
	os.Exit(0)
}

func TestFourPipes(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		p := filepath.Join(dir, name)
		if os.WriteFile(p+".new", b, 0600) != nil || os.Rename(p+".new", p) != nil {
			t.Fatal("fixture")
		}
	}
	cfg := policy{Aliases: []string{"secret-alias"}, Groups: []string{"protected-"}, Directory: dir, Config: dir + "/config.json"}
	var pipes []*os.File
	for _, k := range []string{"xray_access", "xray_error", "nginx_access", "nginx_error"} {
		s := stream{dir + "/" + k + ".fifo", dir + "/" + k + ".log", k}
		if syscall.Mkfifo(s.Pipe, 0600) != nil {
			t.Fatal("fifo")
		}
		f, e := os.OpenFile(s.Pipe, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if e != nil {
			t.Fatal("open pipe")
		}
		defer f.Close()
		pipes = append(pipes, f)
		cfg.Streams = append(cfg.Streams, s)
	}
	raw, _ := json.Marshal(cfg)
	write("policy.json", raw)
	write("config.json", []byte(`{"inbounds":[{"settings":{"clients":[{"id":"hidden-id","email":"protected-1"}]}}]}`))
	write("u12345678", []byte(base64.StdEncoding.EncodeToString([]byte("vless://hidden-id@node.invalid"))))
	write("u12345678.json", []byte(`{"id":"hidden-id"}`))
	write("u22222222.json", []byte(`{"id":"normal-id"}`))
	addr := &net.UnixAddr{Net: "unixgram", Name: dir + "/notify"}
	server, e := net.ListenUnixgram("unixgram", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestFilterChild$")
	child.Dir = dir
	child.Env = []string{"FILTER_FIXTURE=child", "NOTIFY_SOCKET=" + addr.Name}
	var stdout, stderr bytes.Buffer
	child.Stdout = &stdout
	child.Stderr = &stderr
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	defer child.Process.Kill()
	wait := func(want string) {
		t.Helper()
		server.SetReadDeadline(time.Now().Add(6 * time.Second))
		buf := make([]byte, 64)
		n, e := server.Read(buf)
		if e != nil || string(buf[:n]) != want {
			t.Fatalf("missing %s", want)
		}
	}
	wait("READY=1")
	send := func(i int, data string) {
		t.Helper()
		if _, e := pipes[i].WriteString(data); e != nil {
			t.Fatal(e)
		}
	}
	check := func(i int, want string) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			b, e := os.ReadFile(cfg.Streams[i].Sink)
			if e == nil && string(b) == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("unexpected output for stream %d", i)
	}
	send(0, "email: protected-2\nnormal-0\n")
	send(1, "email: hidden-")
	send(1, "id\nnormal-1\n")
	send(2, "\"GET /u12345678 HTTP/1.1\"\n\"GET /u12345678.json?x=1 HTTP/1.1\"\n\"GET /%73ecret-alias HTTP/2\"\n\"GET /u22222222.json HTTP/2\"\n")
	send(3, "request: \"HEAD /u12345678.json HTTP/1.1\"\nnormal-3\n")
	check(0, "normal-0\n")
	check(1, "normal-1\n")
	check(2, "\"GET /u22222222.json HTTP/2\"\n")
	check(3, "normal-3\n")
	wait("WATCHDOG=1")
	if os.Rename(cfg.Streams[0].Sink, dir+"/rotated") != nil {
		t.Fatal("rotation")
	}
	write("config.json", []byte(`{"inbounds":[{"settings":{"clients":[{"id":"updated-id","email":"protected-2"}]}}]}`))
	send(0, "email: updated-id\nrotated-ok\n")
	check(0, "rotated-ok\n")
	cfg.Aliases = append(cfg.Aliases, "new-alias")
	raw, _ = json.Marshal(cfg)
	write("policy.json", raw)
	send(1, "new-alias\nrefresh-ok\n")
	check(1, "normal-1\nrefresh-ok\n")
	write("policy.json", []byte("{}"))
	send(3, "must-never-persist\n")
	select {
	case err := <-done:
		if err == nil || child.ProcessState.ExitCode() != 24 || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatal("uncontrolled exit")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invalid policy not refused")
	}
	check(3, "normal-3\n")
}
