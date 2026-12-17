package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// Only mirror the backend's authorized aggregates. No individual IPs or credentials.
type dailyRow struct {
	Date     string
	Up, Down *int64
}

func statement(body []byte, at time.Time) (string, error) {
	var report struct{ Daily []dailyRow }
	if err := json.Unmarshal(body, &report); err != nil || len(report.Daily) > 90 || len(report.Daily) == 0 {
		return "", fmt.Errorf("invalid daily report")
	}
	var rows []string
	seen := map[string]bool{}
	for _, r := range report.Daily {
		if _, err := time.Parse("2006-01-02", r.Date); err != nil || seen[r.Date] || r.Up == nil || r.Down == nil || *r.Up < 0 || *r.Down < 0 {
			return "", fmt.Errorf("invalid daily row")
		}
		seen[r.Date] = true
		rows = append(rows, fmt.Sprintf("('%s',%d,%d,'%s')", r.Date, *r.Up, *r.Down, at.UTC().Format(time.RFC3339Nano)))
	}
	return "INSERT INTO public.traffic_daily AS t(day,up_bytes,down_bytes,sampled_at) VALUES " + strings.Join(rows, ",") + " ON CONFLICT(day) DO UPDATE SET up_bytes=excluded.up_bytes, down_bytes=excluded.down_bytes,sampled_at=excluded.sampled_at WHERE t.sampled_at < excluded.sampled_at;", nil
}
func mirror(resp *http.Response, queue chan<- string) error {
	if resp.StatusCode != 200 || resp.Request.Method != "GET" || resp.Request.URL.Path != "/admin/traffic_daily/" || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	original := resp.Body
	prefix, err := io.ReadAll(io.LimitReader(original, 65537))
	if err != nil {
		return err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(prefix), original), original}
	if len(prefix) > 65536 {
		return nil
	}
	sql, err := statement(prefix, time.Now())
	if err != nil {
		log.Print("daily shadow skipped: invalid report")
		return nil
	}
	select {
	case queue <- sql:
	default:
		log.Print("daily shadow queue full")
	}
	return nil
}
func shadowWorker(queue <-chan string) {
	for sql := range queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		db, err := pgx.Connect(ctx, dbURL)
		if err == nil {
			_, err = db.Exec(ctx, sql)
			db.Close(ctx)
		}
		if err != nil {
			log.Print("daily shadow sync failed")
		}
		cancel()
	}
}
