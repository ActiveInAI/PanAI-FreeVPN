package quality

import (
	"testing"
	"time"
)

func TestPriority(t *testing.T) {
	h := History{}
	a, b := Nodes[0]+"-vision", Nodes[1]+"-h3"
	slow, fast := 900, 20
	tests := map[string]Sample{a: {OK: true, MS: &slow, Targets: 2}, b: {OK: true, MS: &fast, Targets: 2}}
	now := time.Now()
	for _, want := range []string{a, b, a} {
		p := tests[a]
		tests[a] = Sample{}
		if want == a {
			tests[a] = Sample{OK: true, MS: &slow, Targets: 2}
		}
		r := h.Summarize(tests, now.Unix())
		if r.Check(now) != nil || r.Preferred == nil || *r.Preferred != want {
			t.Fatal("wrong path")
		}
		if r.Check(now.Add(301*time.Second)) != nil || r.Preferred != nil || !r.Stale {
			t.Fatal("stale selection")
		}
		tests[a] = p
	}
}
