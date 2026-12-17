package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"github.com/jackc/pgx/v5"
	"os"
	"strings"
	"testing"
)

const one = `"id":{"enable":true,"role":"business","created":1,"max_ips":2,"usage_limit_GB":30,"subid":"fixture","custom":[2,3]}`

func TestReject(t *testing.T) {
	for _, s := range []string{"{}", "null", "{" + one + "," + one + "}", "{" + one + "}{}", "{\"id\":{}}"} {
		if _, e := decode([]byte(s)); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
}
func TestRoundtrip(t *testing.T) {
	if os.Getenv("PANEL_TEST_DIST") == "" || !strings.HasSuffix(os.Getenv("PGHOST"), "/pgsock") {
		t.Skip("requires isolated socket")
	}
	ctx := context.Background()
	db, e := pgx.Connect(ctx, "dbname=postgres sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close(ctx)
	key := make([]byte, 32)
	block, _ := aes.NewCipher(key)
	box, _ := cipher.NewGCMWithRandomNonce(block)
	items, e := decode([]byte("{" + one + "}"))
	if e != nil {
		t.Fatal(e)
	}
	for _, verify := range []bool{false, false, true} {
		if e = syncRows(ctx, db, box, items, verify); e != nil {
			t.Fatal(e)
		}
	}
	key[0] = 1
	block, _ = aes.NewCipher(key)
	other, _ := cipher.NewGCMWithRandomNonce(block)
	if syncRows(ctx, db, other, items, true) == nil {
		t.Fatal("wrong key accepted")
	}
}
