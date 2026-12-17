package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBrowser(t *testing.T) {
	dist := os.Getenv("PANEL_TEST_DIST")
	if dist == "" {
		t.Skip("requires isolated PostgreSQL and panel test build")
	}
	if !strings.HasSuffix(os.Getenv("PGHOST"), "/pgsock") {
		t.Fatal("isolated test socket required")
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(keyHeader) != "fixture-only" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"name":"test","mode":"super_admin"}`))
	}))
	defer backend.Close()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	origin := "http://localhost:" + strings.Split(srv.URL, ":")[2]
	g := newGateway(origin, backend.URL)
	var err error
	g.pass, err = newPasskeys(origin, make([]byte, 32), "dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/api/v2/", http.StripPrefix("/api/v2", g))
	mux.Handle("/", http.FileServer(http.Dir(dist)))
	cmd := exec.Command("node", "acceptance/browser.cjs", origin, t.TempDir())
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + t.TempDir()}
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%s: %.300s", e, b)
	}
}
