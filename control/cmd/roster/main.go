// A fail-closed, transactionally verified projection. Never writes the original roster.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"io"
	"os"
	"path/filepath"
	"time"
)

type record struct {
	Enabled      *bool        `json:"enable"`
	Role         string       `json:"role"`
	Created      *int64       `json:"created"`
	MaxIPs       *int         `json:"max_ips"`
	Limit        *json.Number `json:"usage_limit_GB"`
	Subscription string       `json:"subid"`
}
type item struct {
	uid, sub, rev [32]byte
	row           record
	raw           []byte
}

var invalid = errors.New("invalid snapshot")

func decode(data []byte) ([]item, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, invalid
	}
	seen := map[string]bool{}
	var rows []item
	for d.More() {
		k, e := d.Token()
		id, ok := k.(string)
		if e != nil || !ok || id == "" || seen[id] {
			return nil, invalid
		}
		seen[id] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, invalid
		}
		var row record
		if json.Unmarshal(raw, &row) != nil || row.Enabled == nil || row.Role == "" || row.Created == nil || row.MaxIPs == nil || row.Limit == nil || row.Subscription == "" {
			return nil, invalid
		}
		payload, _ := json.Marshal([]json.RawMessage{json.RawMessage(fmt.Sprintf("%q", id)), raw})
		if len(payload) == 0 {
			return nil, invalid
		}
		rows = append(rows, item{sha256.Sum256([]byte(id)), sha256.Sum256([]byte(row.Subscription)), sha256.Sum256(payload), row, payload})
	}
	last, e := d.Token()
	if e != nil || last != json.Delim('}') || len(rows) == 0 {
		return nil, invalid
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, invalid
	}
	return rows, nil
}
func syncRows(ctx context.Context, db *pgx.Conn, box cipher.AEAD, items []item, verify bool) error {
	tx, e := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if !verify {
		if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(84310718)"); e != nil {
			return e
		}
		batch := &pgx.Batch{}
		ids := make([][]byte, 0, len(items))
		for i := range items {
			a := &items[i]
			ids = append(ids, a.uid[:])
			sealed := box.Seal(nil, nil, a.raw, a.uid[:])
			batch.Queue(`INSERT INTO roster.accounts AS r(uid,enabled,account_role,created,max_ips,limit_gb,subscription,metadata,revision)
   VALUES($1,$2,$3,$4,$5,$6::text::numeric,$7,$8,$9)
   ON CONFLICT(uid) DO UPDATE SET enabled=excluded.enabled,account_role=excluded.account_role,
    created=excluded.created,max_ips=excluded.max_ips,limit_gb=excluded.limit_gb,subscription=excluded.subscription,
    metadata=excluded.metadata,revision=excluded.revision,present=true
   WHERE NOT r.present OR r.revision<>excluded.revision`, a.uid[:], *a.row.Enabled, a.row.Role, *a.row.Created, *a.row.MaxIPs, a.row.Limit.String(), a.sub[:], sealed, a.rev[:])
		}
		batch.Queue("UPDATE roster.accounts SET present=false WHERE present AND NOT(uid=ANY($1::bytea[]))", ids)
		if e = tx.SendBatch(ctx, batch).Close(); e != nil {
			return e
		}
	}
	expected := make(map[[32]byte]*item, len(items))
	for i := range items {
		expected[items[i].uid] = &items[i]
	}
	rows, e := tx.Query(ctx, "SELECT uid,enabled,account_role,created,max_ips,limit_gb::text,subscription,metadata,revision FROM roster.accounts WHERE present")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id, sub, blob, revision []byte
		var enabled bool
		var role, limit string
		var created int64
		var max int
		if e = rows.Scan(&id, &enabled, &role, &created, &max, &limit, &sub, &blob, &revision); e != nil {
			return e
		}
		if len(id) != 32 {
			return invalid
		}
		a := expected[[32]byte(id)]
		if a == nil || enabled != *a.row.Enabled || role != a.row.Role || created != *a.row.Created || max != *a.row.MaxIPs || limit != a.row.Limit.String() || !bytes.Equal(sub, a.sub[:]) || !bytes.Equal(revision, a.rev[:]) {
			return invalid
		}
		plain, e := box.Open(nil, nil, blob, id)
		if e != nil || !bytes.Equal(plain, a.raw) {
			return invalid
		}
		delete(expected, a.uid)
	}
	if rows.Err() != nil || len(expected) != 0 {
		return invalid
	}
	return tx.Commit(ctx)
}
func run() error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return invalid
	}
	data, e := os.ReadFile(filepath.Join(dir, "roster"))
	if e != nil {
		return e
	}
	items, e := decode(data)
	if e != nil {
		return e
	}
	key, e := os.ReadFile(filepath.Join(dir, "key"))
	if e != nil || len(key) != 32 {
		return invalid
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return e
	}
	box, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	dbname := "panai_shadow"
	verify := false
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "verify-restore" {
			return invalid
		}
		dbname = "panai_roster_drill"
		verify = true
	}
	db, e := pgx.Connect(ctx, "host=/var/run/postgresql user=panai_roster sslmode=disable dbname="+dbname)
	if e != nil {
		return e
	}
	defer db.Close(ctx)
	if e = syncRows(ctx, db, box, items, verify); e != nil {
		return e
	}
	fmt.Printf("verified rows=%d restore=%t\n", len(items), verify)
	return nil
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "roster verification failed")
		os.Exit(1)
	}
}
