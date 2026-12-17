package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrune(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	for i := 1; i <= 5; i++ {
		b := []byte{byte(i)}
		p := filepath.Join(root, fmt.Sprintf("iad-2026010%d-000000-%x.dump.gpg", i, sha256.Sum256(b)))
		if os.WriteFile(p, b, 0600) != nil || os.Chtimes(p, now, now.Add(-12*24*time.Hour)) != nil {
			t.Fatal("fixture")
		}
	}
	err := prune(context.Background(), root, "iad", now, func(_ context.Context, b []byte) error {
		if b[0] == 4 {
			return failed
		}
		return nil
	})
	left, _ := os.ReadDir(root)
	if err != nil || len(left) != 3 || left[0].Name()[:12] != "iad-20260103" {
		t.Fatal("retention")
	}
}

func TestReplicaPosition(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		want     bool
	}{
		{"123|0/F", "123|0/F", true},
		{"123|0/F", "123|1/0", true},
		{"123|1/0", "123|0/FFFFFFFF", false},
		{"123|0/1", "321|0/2", false},
		{"", "", false},
		{"123|0/1", "123|0/2\nother", false},
		{"123|0/1", "123|0/100000000", false},
	} {
		if caughtUp(tc.src, tc.dst) != tc.want {
			t.Fatal(tc)
		}
	}
}
