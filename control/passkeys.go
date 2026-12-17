package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
)

const dbURL = "host=/var/run/postgresql dbname=panai_shadow user=panai_shadow sslmode=disable connect_timeout=3"
const ceremonyCookie = "__Host-panai-challenge"

type account struct {
	ID   []byte
	keys []wa.Credential
}

func (a account) WebAuthnID() []byte { return a.ID }
func (a account) WebAuthnName() string {
	return "Panel " + base64.RawURLEncoding.EncodeToString(a.ID[:6])
}
func (a account) WebAuthnDisplayName() string          { return a.WebAuthnName() }
func (a account) WebAuthnCredentials() []wa.Credential { return a.keys }

type ceremony struct {
	data    wa.SessionData
	id      [32]byte
	action  string
	expires time.Time
}
type passkeys struct {
	auth    *wa.WebAuthn
	wrap    cipher.AEAD
	mu      sync.Mutex
	pending map[string]ceremony
	db      string
}

func newPasskeys(origin string, secret []byte, db string) (*passkeys, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	auth, err := wa.New(&wa.Config{RPID: u.Hostname(), RPDisplayName: "PanAI VPN", RPOrigins: []string{origin}, AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: "required", UserVerification: "required"}})
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	wrap, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &passkeys{auth: auth, wrap: wrap, pending: make(map[string]ceremony), db: db}, nil
}
func (g *gateway) initPasskeys() error {
	key, err := os.ReadFile(filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "wrap"))
	if err != nil || len(key) != 32 {
		return errors.New("missing wrapping credential")
	}
	g.pass, err = newPasskeys(g.origin, key, dbURL)
	clear(key)
	return err
}
func (g *gateway) passkey(w http.ResponseWriter, r *http.Request, id [32]byte) {
	p := g.pass
	w.Header().Set("Cache-Control", "no-store")
	if p == nil || r.Method != "POST" || r.Header.Get("Origin") != g.origin || r.Header.Get("X-Panel-Request") != "1" {
		w.WriteHeader(403)
		return
	}
	action := r.URL.Path
	g.mu.Lock()
	s := g.sessions[id]
	g.mu.Unlock()
	now := g.now()
	if action != "/passkey/login/" && (!now.Before(s.until) || s.key == "" || r.Header.Get(keyHeader) != s.key) {
		w.WriteHeader(401)
		return
	}
	owner := sha256.Sum256([]byte(s.key))
	a := account{ID: owner[:]}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if action == "/passkey/remove/" {
		conn, e := pgx.Connect(ctx, p.db)
		if e != nil {
			w.WriteHeader(503)
			return
		}
		defer conn.Close(ctx)
		if _, e = conn.Exec(ctx, "DELETE FROM public.panel_passkeys WHERE handle=$1", a.ID); e != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
		return
	}
	if action != "/passkey/login/" && action != "/passkey/register/" {
		w.WriteHeader(404)
		return
	}
	if r.URL.RawQuery == "begin" {
		var opts any
		var data *wa.SessionData
		var e error
		if action == "/passkey/login/" {
			opts, data, e = p.auth.BeginDiscoverableLogin(wa.WithUserVerification("required"))
		} else {
			opts, data, e = p.auth.BeginRegistration(a, wa.WithResidentKeyRequirement("required"))
		}
		if e != nil {
			w.WriteHeader(500)
			return
		}
		var b [32]byte
		rand.Read(b[:])
		token := base64.RawURLEncoding.EncodeToString(b[:])
		p.mu.Lock()
		for k, c := range p.pending {
			if !now.Before(c.expires) {
				delete(p.pending, k)
			}
		}
		if len(p.pending) >= 512 {
			p.mu.Unlock()
			w.WriteHeader(429)
			return
		}
		p.pending[token] = ceremony{*data, id, action, now.Add(2 * time.Minute)}
		p.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 120})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(opts)
		return
	}
	cookie, e := r.Cookie(ceremonyCookie)
	if e != nil || r.URL.RawQuery != "finish" {
		w.WriteHeader(400)
		return
	}
	p.mu.Lock()
	c, ok := p.pending[cookie.Value]
	delete(p.pending, cookie.Value)
	p.mu.Unlock()
	if !ok || c.id != id || c.action != action || !now.Before(c.expires) {
		w.WriteHeader(401)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	conn, e := pgx.Connect(ctx, p.db)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer conn.Close(ctx)
	if action == "/passkey/register/" {
		cred, e := p.auth.FinishRegistration(a, c.data, r)
		if e != nil || !cred.Flags.UserVerified {
			w.WriteHeader(403)
			return
		}
		sealed := p.wrap.Seal(nil, nil, []byte(s.key), append(bytes.Clone(a.ID), cred.ID...))
		_, e = conn.Exec(ctx, "INSERT INTO public.panel_passkeys (credential_id, handle, credential, sealed) VALUES ($1,$2,$3,$4)", cred.ID, a.ID, cred, sealed)
		if e != nil {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(204)
		return
	}
	var sealed []byte
	var old wa.Credential
	lookup := func(rawID, handle []byte) (wa.User, error) {
		e := conn.QueryRow(ctx, "SELECT credential,sealed FROM public.panel_passkeys WHERE credential_id=$1 AND handle=$2", rawID, handle).Scan(&old, &sealed)
		if e != nil || len(handle) != 32 || !bytes.Equal(rawID, old.ID) {
			return nil, errors.New("unregistered")
		}
		a = account{ID: handle, keys: []wa.Credential{old}}
		return a, nil
	}
	cred, e := p.auth.FinishDiscoverableLogin(lookup, c.data, r)
	if e != nil || cred.Authenticator.CloneWarning || !cred.Flags.UserVerified {
		w.WriteHeader(401)
		return
	}
	key, e := p.wrap.Open(nil, nil, sealed, append(bytes.Clone(a.ID), cred.ID...))
	if e != nil {
		w.WriteHeader(401)
		return
	}
	defer clear(key)
	tag, e := conn.Exec(ctx, "UPDATE public.panel_passkeys SET credential=$1 WHERE credential_id=$2 AND sealed=$3 AND credential=$4", cred, cred.ID, sealed, &old)
	if e != nil || tag.RowsAffected() != 1 {
		w.WriteHeader(401)
		return
	}
	r.Header.Set(keyHeader, string(key))
	g.exchange(w, r, id, true)
}
