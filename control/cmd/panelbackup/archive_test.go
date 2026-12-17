package main

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestArchive(t *testing.T) {
	f := map[string][]byte{panel + "file": []byte("unit"), metadata: []byte(fmt.Sprintf(`{"revision":"123456789abc","files":{"file":"%s"}}`, digest([]byte("unit")))), config + "config.json": []byte(`{"nodes":[{}]}`), config + "roster.json": []byte(`{"uid":{"subid":"u12345678"}}`), "var/www/sub/u12345678": []byte(base64.StdEncoding.EncodeToString([]byte("vless://uid@host"))), "var/www/sub/u12345678.json": []byte(`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"users":[{"id":"uid"}]}]}}]}`)}
	b, e := pack(f)
	if e != nil {
		t.Fatal(e)
	}
	if r, e := verify(b); e != nil || r.Pairs != 1 {
		t.Fatal("restore failed")
	}
	if _, e = verify(b[:len(b)-5]); e == nil {
		t.Fatal("accepted damaged archive")
	}
	f["var/www/sub/u12345678.json"] = []byte("{}")
	b, _ = pack(f)
	if _, e = verify(b); e == nil {
		t.Fatal("accepted missing identity")
	}
	f["../wrong"] = nil
	if _, e = pack(f); e == nil {
		t.Fatal("traversal")
	}
}
