package main

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const replicaSocket = " -h /etc/postgresql/16/panai-replica -p 5433"
const sourceSQL = "SELECT system_identifier,pg_current_wal_flush_lsn() FROM pg_control_system() WHERE NOT pg_is_in_recovery() AND EXISTS (SELECT 1 FROM pg_stat_replication JOIN pg_stat_ssl USING(pid) WHERE state='streaming' AND ssl AND version='TLSv1.3' AND application_name='panai_lax' AND usename='panai_stream')"
const replicaSQL = "SELECT system_identifier,pg_last_wal_replay_lsn() FROM pg_control_system() WHERE pg_is_in_recovery() AND NOT pg_is_wal_replay_paused() AND EXISTS (SELECT 1 FROM pg_stat_wal_receiver WHERE status='streaming' AND slot_name='panai_lax_20')"

var position = regexp.MustCompile(`^([0-9]+)\|([0-9A-F]{1,8})/([0-9A-F]{1,8})$`)

func caughtUp(primary, standby string) bool {
	a, b := position.FindStringSubmatch(primary), position.FindStringSubmatch(standby)
	if a == nil || b == nil || a[1] != b[1] {
		return false
	}
	lsn := func(x []string) uint64 {
		hi, _ := strconv.ParseUint(x[2], 16, 32)
		lo, _ := strconv.ParseUint(x[3], 16, 32)
		return hi<<32 | lo
	}
	return lsn(b) >= lsn(a)
}

func remote(ctx context.Context, config, host, command string) *exec.Cmd {
	return exec.CommandContext(ctx, "ssh", "-T", "-F", config, "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes", "-o", "ConnectionAttempts=1", "-o", "ConnectTimeout=6", "vpnrepair-"+host, command)
}

// Compare a fresh flush position with a subsequent replay position from the same cluster.
// Keep the ordinary backup path when the read-only source is not independently verified.
func selectSource(ctx context.Context, config, node string) (string, string) {
	if node != "iad" {
		return node, ""
	}
	probe, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	read := func(host, guard, socket, query string) string {
		cmd := guard + " && timeout 5 runuser -u postgres -- psql -XAtqw" + socket + " -d panai_shadow -v ON_ERROR_STOP=1 -c \"" + query + "\""
		data, err := remote(probe, config, host, cmd).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
	first := read("iad", "test ! -e /root/a1-standby/PRIMARY_FENCED && systemctl is-active --quiet panai-panel-api", "", sourceSQL)
	if first != "" {
		last := read("lax", "test -e /root/a1-standby/PRIMARY_FENCED && systemctl is-active --quiet panai-pg-replica", replicaSocket, replicaSQL)
		if caughtUp(first, last) {
			return "lax", replicaSocket
		}
	}
	return node, ""
}
