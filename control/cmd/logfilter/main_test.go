package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"syscall"
	"testing"
)

func TestFilter(t *testing.T) {
	root := t.TempDir()
	pipe := root + "/pipe"
	dst := root + "/out"
	if syscall.Mkfifo(pipe, 0600) != nil {
		t.Fatal("fifo")
	}
	s := stream{pipe, dst, "nginx_access"}
	cfg := policy{[]string{"restricted"}, []string{"private-"}, root + "/x", root, []stream{s}}
	b, _ := json.Marshal(cfg)
	must := func(path string, data []byte) {
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("fixture")
		}
	}
	must(root+"/p", b)
	must(root+"/x", []byte(`{"inbounds":[{"settings":{"clients":[{"id":"credential","email":"private-test"}]}}]}`))
	must(root+"/u1234", []byte(base64.StdEncoding.EncodeToString([]byte("vless://credential@host"))))
	if run(root+"/p", true) != nil {
		t.Fatal("policy")
	}
	f := filter{path: root + "/p"}
	r := reader{cfg: s}
	for _, v := range []string{"public\n\"GET /u", "1234 HTTP/1.1\"\nemail: private-x\n", "\"GET /%72estricted HTTP/1.1\"\n", "not-restricted\n"} {
		if r.consume(&f, []byte(v)) != nil {
			t.Fatal("read")
		}
	}
	out, e := os.ReadFile(dst)
	if e != nil || string(out) != "public\nnot-restricted\n" {
		t.Fatal("unexpected retained record")
	}
	if os.Rename(dst, dst+".1") != nil || r.consume(&f, []byte("after\n")) != nil {
		t.Fatal("rotation")
	}
	if r.consume(&f, bytes.Repeat([]byte{'a'}, 1<<20+1)) == nil {
		t.Fatal("oversize")
	}
	must(root+"/p", []byte("{}"))
	if f.refresh() == nil {
		t.Fatal("bad policy")
	}
}
