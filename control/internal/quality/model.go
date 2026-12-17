package quality

import (
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

var Nodes = []string{"USA-IAD-A1", "NZL-AKL-A1", "USA-LAX-A1"}
var Kinds = []string{"vision", "h3"}

type Sample struct {
	At      int64 `json:"at"`
	OK      bool  `json:"ok"`
	MS      *int  `json:"ms"`
	Targets int   `json:"targets"`
}
type Row struct {
	Code      string  `json:"code"`
	Transport string  `json:"transport"`
	OK        bool    `json:"ok"`
	MS        *int    `json:"ms"`
	Targets   int     `json:"targets"`
	Samples   int     `json:"samples"`
	Jitter    *int    `json:"jitter"`
	Median    *int    `json:"median"`
	Score     *int    `json:"score"`
	Success   float64 `json:"success"`
}
type Report struct {
	At        int64   `json:"at"`
	Preferred *string `json:"preferred"`
	Stale     bool    `json:"stale"`
	Rows      []Row   `json:"rows"`
}
type History struct {
	Series    map[string][]Sample `json:"history"`
	Preferred string              `json:"preferred"`
}

func rounded(f float64) *int { n := int(math.RoundToEven(f)); return &n }
func (h *History) Summarize(samples map[string]Sample, at int64) Report {
	if h.Series == nil {
		h.Series = map[string][]Sample{}
	}
	r := Report{At: at}
	best := ""
	high := -1 << 30
	old := -1 << 30
	for _, kind := range Kinds {
		for _, code := range Nodes {
			k := code + "-" + kind
			s := samples[k]
			s.At = at
			var series []Sample
			for _, v := range h.Series[k] {
				if v.At >= at-3600 && v.At <= at {
					series = append(series, v)
				}
			}
			series = append(series, s)
			if len(series) > 30 {
				series = series[len(series)-30:]
			}
			h.Series[k] = series
			item := Row{Code: code, Transport: kind, OK: s.OK, MS: s.MS, Targets: s.Targets, Samples: len(series)}
			var delays []int
			var jitter float64
			for _, v := range series {
				if v.OK && v.MS != nil {
					if len(delays) > 0 {
						jitter += math.Abs(float64(*v.MS - delays[len(delays)-1]))
					}
					delays = append(delays, *v.MS)
				}
			}
			count := len(delays)
			rate := float64(count) / float64(len(series))
			item.Success = math.RoundToEven(rate*1000) / 10
			if count > 0 {
				sort.Ints(delays)
				item.Median = rounded(float64(delays[count/2]+delays[(count-1)/2]) / 2)
				if count > 1 {
					item.Jitter = rounded(jitter / float64(count-1))
					jitter = float64(*item.Jitter)
				}
				if s.OK {
					item.Score = rounded(1000*rate - float64(*item.Median) - jitter/2)
					if k == h.Preferred {
						old = *item.Score
					}
					if best == "" || strings.HasSuffix(best, "-"+kind) && *item.Score > high {
						best = k
						high = *item.Score
					}
				}
			}
			r.Rows = append(r.Rows, item)
		}
	}
	if best != "" {
		if old+80 >= high && strings.HasSuffix(best, "-vision") == strings.HasSuffix(h.Preferred, "-vision") {
			best = h.Preferred
		}
		r.Preferred = &best
	}
	h.Preferred = best
	return r
}
func (r *Report) Check(now time.Time) error {
	bad := errors.New("invalid path evidence")
	if r.At <= 0 || r.At > now.Unix()+30 || len(r.Rows) != len(Nodes)*2 {
		return bad
	}
	seen := map[string]bool{}
	for _, code := range Nodes {
		for _, kind := range Kinds {
			seen[code+"-"+kind] = true
		}
	}
	eligible := false
	primary := false
	for _, v := range r.Rows {
		k := v.Code + "-" + v.Transport
		if !seen[k] || v.Samples < 1 || v.Samples > 30 || v.Targets < 0 || v.Targets > 2 || v.Success < 0 || v.Success > 100 || v.OK != (v.MS != nil && v.Targets == 2) || v.OK != (v.Score != nil) {
			return bad
		}
		delete(seen, k)
		if v.Score != nil && (*v.Score < -20000 || *v.Score > 20000) {
			return bad
		}
		for _, ms := range []*int{v.MS, v.Median, v.Jitter} {
			if ms != nil && (*ms < 0 || *ms > 10000) {
				return bad
			}
		}
		if v.OK && v.Transport == "vision" {
			primary = true
		}
		if v.OK && r.Preferred != nil && k == *r.Preferred {
			eligible = true
		}
	}
	if r.Preferred != nil && (!eligible || primary && !strings.HasSuffix(*r.Preferred, "-vision")) {
		return bad
	}
	r.Stale = now.Unix()-r.At > 300
	if r.Stale {
		r.Preferred = nil
	}
	return nil
}
