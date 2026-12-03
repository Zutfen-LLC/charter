//go:build pp10restore

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"path/filepath"
	"testing"
)

// Detailed synthetic state stays in owner-only local custody, never the report.
// Original before/after images let a reviewer inspect actual audit attribution.
func pp10RestoreRetainState(t *testing.T, pool *pgxpool.Pool, tenant, dir, label string) {
	t.Helper()
	tables := []string{"synthetic_membership_requests", "synthetic_membership_grants", "synthetic_membership_audit", "synthetic_inspection_requests", "synthetic_inspection_audit", "synthetic_read_requests", "synthetic_read_grants", "synthetic_read_decisions"}
	for _, table := range tables {
		var raw string
		if err := pool.QueryRow(context.Background(), "SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x))::text,'[]') FROM "+table+" x WHERE tenant_id=$1", tenant).Scan(&raw); err != nil {
			t.Fatal("private state capture failed")
		}
		file, err := os.OpenFile(filepath.Join(dir, label+"-"+table+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("private state exclusive create failed")
		}
		_, writeErr := file.WriteString(raw + "\n")
		syncErr := file.Sync()
		closeErr := file.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("private state retention failed")
		}
	}
}
