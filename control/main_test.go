package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSession(t *testing.T) {
	const origin = "https://panel.example"
	valid := true
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("cookie forwarded")
		}
		if r.Header.Get(keyHeader) != "fixture" || !valid {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("{}"))
	}))
	defer api.Close()
	g := newGateway(origin, api.URL)
	var cookie *http.Cookie
	send := func(path, from, key string, expect int) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", origin+path, nil)
		req.Header.Set("Origin", from)
		req.Header.Set("X-Panel-Request", "1")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if key != "" {
			req.Header.Set(keyHeader, key)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code != expect {
			t.Fatalf("%s: got %d want %d", path, w.Code, expect)
		}
		return w
	}
	login := func() {
		w := send("/session/login/", origin, "fixture", 204)
		cookie = w.Result().Cookies()[0]
		if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || strings.Contains(w.Header().Get("Set-Cookie"), "fixture") {
			t.Fatal("unsafe cookie")
		}
	}
	send("/session/login/", origin, "invalid", 401)
	send("/session/login/", "https://other.example", "fixture", 403)
	login()
	send("/admin/user/", origin, "", 200)
	send("/admin/user/", "https://other.example", "", 403)
	send("/session/logout/", origin, "", 204)
	send("/admin/user/", origin, "", 401)
	login()
	g.now = func() time.Time { return time.Now().Add(9 * time.Hour) }
	send("/admin/user/", origin, "", 401)
	login()
	valid = false
	send("/admin/user/", origin, "", 401)
}

func TestDaily(t *testing.T) {
	row := `{"date":"2026-12-01","up":0,"down":123}`
	for _, bad := range []string{row + "," + row, strings.Replace(row, "123", "-1", 1), strings.Replace(row, "123", "null", 1), strings.Replace(row, "2026", "'2026", 1)} {
		if _, err := statement([]byte(`{"daily":[`+bad+`]}`), time.Now()); err == nil {
			t.Fatal("accepted bad input")
		}
	}
	if _, err := statement([]byte(`{"daily":[`+row+`]}`), time.Now()); err != nil {
		t.Fatal(err)
	}
}
