package main

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestVersions(t *testing.T) {
	if !newer("26.10.1", "26.9.12") || newer("26.2.3", "26.2.3") || version.MatchString("../26.1.1") {
		t.Fatal("version")
	}
}
func TestArchive(t *testing.T) {
	for _, dup := range []bool{false, true} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		add := func() { w, _ := z.Create("xray"); w.Write([]byte("\x7fELFfixture")) }
		add()
		if dup {
			add()
		}
		z.Close()
		r := release{Size: int64(b.Len()), Archive: digest(b.Bytes())}
		if _, e := unpack(b.Bytes(), r); (e != nil) != dup {
			t.Fatal("duplicate detection")
		}
		r.Archive = "bad"
		if _, e := unpack(b.Bytes(), r); e == nil {
			t.Fatal("digest")
		}
	}
}
