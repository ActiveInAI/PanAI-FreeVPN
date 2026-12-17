package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/http"
	"panai/control/internal/quality"
	"time"
)

func networkQuality(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	db, e := pgx.Connect(ctx, dbURL)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer db.Close(ctx)
	var report quality.Report
	e = db.QueryRow(ctx, "SELECT report FROM public.path_quality WHERE id=1").Scan(&report)
	if errors.Is(e, pgx.ErrNoRows) {
		report = quality.Report{Rows: []quality.Row{}, Stale: true}
	} else if e != nil || report.Check(time.Now()) != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}
