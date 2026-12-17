// Loopback gateway. nginx strips /api/v2/ and preserves /deploy/.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"
)

const keyHeader = "Hiddify-API-Key"
const cookieName = "__Host-panai"
const lifetime = 8 * time.Hour

type session struct {
	key   string
	until time.Time
}
type gateway struct {
	cdn              controller
	pass             *passkeys
	origin, upstream string
	proxy            *httputil.ReverseProxy
	now              func() time.Time
	mu               sync.Mutex
	sessions         map[[32]byte]session
}

func newGateway(origin, upstream string) *gateway {
	u, err := url.Parse(upstream)
	if err != nil {
		panic(err)
	}
	return &gateway{origin: origin, upstream: upstream, now: time.Now, sessions: make(map[[32]byte]session),
		proxy: &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(u)
			if p.In.URL.Path == "/admin/traffic_daily/" {
				p.Out.Header.Set("Accept-Encoding", "identity")
			}
			p.Out.Header.Del("Cookie")
			p.Out.Header.Del("X-Panel-Request")
			p.Out.Header.Set(keyHeader, p.In.Header.Get(keyHeader))
			p.Out.Header["X-Forwarded-For"] = p.In.Header.Values("X-Forwarded-For")
		}}}
}
func (g *gateway) exchange(w http.ResponseWriter, r *http.Request, id [32]byte, login bool) {
	if r.Method != "POST" || r.Header.Get("Origin") != g.origin || r.Header.Get("X-Panel-Request") != "1" {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	c := &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	key := r.Header.Get(keyHeader)
	if login {
		if key == "" || len(key) > 4096 {
			w.WriteHeader(401)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), "GET", g.upstream+"/admin/me/", nil)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		req.Header.Set(keyHeader, key)
		req.Header.Set("X-Forwarded-For", r.Header.Get("X-Forwarded-For"))
		client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			if resp.StatusCode == 401 {
				w.WriteHeader(401)
			} else {
				w.WriteHeader(503)
			}
			return
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sessions, id)
	if login {
		now := g.now()
		for k, v := range g.sessions {
			if !now.Before(v.until) {
				delete(g.sessions, k)
			}
		}
		if len(g.sessions) >= 4096 {
			w.WriteHeader(429)
			return
		}
		var token [32]byte
		rand.Read(token[:])
		c.Value = base64.RawURLEncoding.EncodeToString(token[:])
		c.MaxAge = int(lifetime.Seconds())
		g.sessions[sha256.Sum256([]byte(c.Value))] = session{key, now.Add(lifetime)}
	}
	http.SetCookie(w, c)
	w.WriteHeader(204)
}
func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var id [32]byte
	cookie, err := r.Cookie(cookieName)
	if err == nil {
		id = sha256.Sum256([]byte(cookie.Value))
	}
	switch r.URL.Path {
	case "/passkey/register/", "/passkey/remove/", "/passkey/login/":
		g.passkey(w, r, id)
		return
	case "/session/login/", "/session/logout/":
		g.exchange(w, r, id, r.URL.Path == "/session/login/")
		return
	}
	if err == nil && r.Header.Get(keyHeader) == "" && r.Header.Get("X-Panel-Request") == "1" {
		if r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
			(r.Method != "GET" || r.Header.Get("Origin") != "") && r.Header.Get("Origin") != g.origin {
			w.WriteHeader(403)
			return
		}
		g.mu.Lock()
		s, ok := g.sessions[id]
		if !g.now().Before(s.until) {
			delete(g.sessions, id)
			ok = false
		}
		g.mu.Unlock()
		if !ok {
			w.WriteHeader(401)
			return
		}
		r.Header.Set(keyHeader, s.key)
	}
	if r.URL.Path == "/admin/cdn/" || r.URL.Path == "/admin/network_quality/" {
		g.managedRoute(w, r)
		return
	}
	g.proxy.ServeHTTP(w, r)
}
func main() {
	origin := os.Getenv("PANEL_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || origin != "https://"+u.Host {
		log.Fatal("invalid PANEL_ORIGIN")
	}
	g := newGateway(origin, "http://127.0.0.1:9009")
	if os.Getenv("PANEL_PASSKEY") == "1" {
		if err := g.initPasskeys(); err != nil {
			log.Fatal("passkey initialization failed")
		}
	}
	if os.Getenv("PANEL_SHADOW") == "1" {
		queue := make(chan string, 8)
		go shadowWorker(queue)
		g.proxy.ModifyResponse = func(r *http.Response) error { return mirror(r, queue) }
	}
	srv := http.Server{Addr: "127.0.0.1:9010", Handler: g, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	log.Fatal(srv.ListenAndServe())
}
