package main

import (
	"encoding/json"
	"errors"
	"os"
	"panai/control/internal/priority"
	"path/filepath"
	"regexp"
)

var bad = errors.New("invalid publication")

func batch(src, dst string) error {
	var nodes map[string]int
	if json.NewDecoder(os.Stdin).Decode(&nodes) != nil || len(nodes) == 0 {
		return bad
	}
	for _, p := range nodes {
		if p != priority.Port {
			return bad
		}
	}
	if os.Mkdir(dst, 0700) != nil {
		return bad
	}
	files, e := os.ReadDir(src)
	if e != nil {
		return bad
	}
	sub := regexp.MustCompile(`^u[a-f0-9]{8,32}\.json$`)
	count := 0
	for _, f := range files {
		if !sub.MatchString(f.Name()) {
			continue
		}
		st, e := f.Info()
		if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return bad
		}
		raw, e := os.ReadFile(filepath.Join(src, f.Name()))
		if e != nil {
			return bad
		}
		b, e := priority.Compile(raw, nodes)
		if e != nil {
			return e
		}
		if os.WriteFile(filepath.Join(dst, f.Name()), append(b, '\n'), 0600) != nil {
			return bad
		}
		count++
	}
	if count == 0 {
		return bad
	}
	return nil
}
