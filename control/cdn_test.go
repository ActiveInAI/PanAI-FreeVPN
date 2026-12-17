package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCDN(t *testing.T) {
	const origin = "https://panel.example"
	mode := "super_admin"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/me/" || r.Header.Get(keyHeader) != "fixture" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprintf(w, `{"mode":%q,"can_write":true}`, mode)
	}))
	defer api.Close()
	g := newGateway(origin, api.URL)
	var state cdnState
	g.cdn = func(_ context.Context, c *cdnChange) (cdnState, error) {
		if c != nil {
			state.Enabled = *c.Enabled
			state.Revision++
		}
		return state, nil
	}
	send := func(key, src, body string, want int) {
		t.Helper()
		req := httptest.NewRequest("PUT", origin+"/admin/cdn/", strings.NewReader(body))
		req.Header.Set("Origin", src)
		req.Header.Set("X-Panel-Request", "1")
		req.Header.Set(keyHeader, key)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%d want %d", w.Code, want)
		}
	}
	const on = `{"revision":0,"enabled":true}`
	send("", origin, on, 401)
	send("fixture", origin, on, 409)
	state.Verified = true
	mode = "report_reader"
	send("fixture", origin, on, 403)
	mode = "super_admin"
	send("fixture", "https://other.invalid", on, 403)
	send("fixture", origin, on, 200)
	send("fixture", origin, on, 409)
	state.Verified = false
	send("fixture", origin, `{"revision":1,"enabled":false}`, 200)
	if state.Enabled || state.Revision != 2 {
		t.Fatal("state")
	}
}
