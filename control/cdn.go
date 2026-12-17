package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

// CDN provisioning is external. No client-supplied host, URL or credential is
// accepted. An absent controller means direct XHTTP, never automatic CDN.
type cdnState struct {
	Enabled  bool   `json:"enabled"`
	Verified bool   `json:"verified"`
	Revision uint64 `json:"revision"`
}
type cdnChange struct {
	Enabled  *bool   `json:"enabled"`
	Revision *uint64 `json:"revision"`
}
type controller func(context.Context, *cdnChange) (cdnState, error)

func localController(ctx context.Context, change *cdnChange) (cdnState, error) {
	const socket = "/run/panai-cdn/control.sock"
	if _, err := os.Lstat(socket); errors.Is(err, os.ErrNotExist) && change == nil {
		return cdnState{}, nil
	}
	var result cdnState
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return result, err
	}
	if err = json.NewEncoder(conn).Encode(change); err != nil {
		return result, err
	}
	err = json.NewDecoder(io.LimitReader(conn, 1024)).Decode(&result)
	return result, err
}

func (g *gateway) managedRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	write := r.Method == http.MethodPut
	qualityRequest := r.URL.Path == "/admin/network_quality/"
	if qualityRequest && r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	if !write && r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	k := r.Header.Get(keyHeader)
	if k == "" {
		w.WriteHeader(401)
		return
	}
	if write && (r.Header.Get("Origin") != g.origin || r.Header.Get("X-Panel-Request") != "1") {
		w.WriteHeader(403)
		return
	}
	req, e := http.NewRequestWithContext(r.Context(), "GET", g.upstream+"/admin/me/", nil)
	if e != nil {
		w.WriteHeader(500)
		return
	}
	req.Header.Set(keyHeader, k)
	req.Header.Set("X-Forwarded-For", r.Header.Get("X-Forwarded-For"))
	resp, e := (&http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer resp.Body.Close()
	var me struct {
		Mode     string `json:"mode"`
		CanWrite bool   `json:"can_write"`
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 {
			w.WriteHeader(401)
		} else {
			w.WriteHeader(403)
		}
		return
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&me) != nil || me.Mode == "" || me.Mode == "report_reader" {
		w.WriteHeader(403)
		return
	}
	if qualityRequest {
		networkQuality(w, r)
		return
	}
	allowed := me.CanWrite && me.Mode == "super_admin"
	ctl := g.cdn
	if ctl == nil {
		ctl = localController
	}
	if write && !allowed {
		w.WriteHeader(403)
		return
	}
	current, err := ctl(r.Context(), nil)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if write {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
		var change cdnChange
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err != nil || !json.Valid(b) || dec.Decode(&change) != nil || change.Enabled == nil || change.Revision == nil {
			w.WriteHeader(400)
			return
		}
		if *change.Revision != current.Revision || (*change.Enabled && !current.Verified) {
			w.WriteHeader(409)
			return
		}
		if *change.Enabled != current.Enabled {
			log.Printf("cdn request revision=%d enabled=%t", current.Revision, *change.Enabled)
			updated, err := ctl(r.Context(), &change)
			if err != nil || updated.Revision <= current.Revision || updated.Enabled != *change.Enabled || (updated.Enabled && !updated.Verified) {
				w.WriteHeader(503)
				return
			}
			current = updated
			log.Printf("cdn confirmed revision=%d enabled=%t", current.Revision, current.Enabled)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		cdnState
		Write bool `json:"write"`
	}{current, allowed})
}
