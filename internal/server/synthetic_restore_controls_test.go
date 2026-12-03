//go:build pp10restore

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"testing"
)

// Each fault starts only after a successful, real HTTP positive on this path.
// Faults are disposable fixture changes, never a new authority or product fix.
func pp10RestoreFaultControls(t *testing.T, f *membershipHTTP, projection, path string, add func(pp10RestoreRow)) {
	t.Helper()
	tables := map[string][2]string{
		"membership": {"synthetic_membership_grants", "synthetic_membership_audit"},
		"inspection": {"synthetic_inspection_requests", "synthetic_inspection_audit"},
		"lifecycle":  {"synthetic_read_grants", "synthetic_read_decisions"},
		"audit":      {"synthetic_read_grants", "synthetic_read_decisions"},
	}
	pair, ok := tables[projection]
	if !ok {
		t.Fatal("unknown qualification path")
	}
	role := pgx.Identifier{f.records.Config().ConnConfig.User}.Sanitize()
	before := pp10RestoreTableCount(t, f.e.st.DB, f.ctx, pair[1], f.e.tenant)
	f.exec(t, `REVOKE SELECT ON `+pair[0]+` FROM charter_synthetic_inspection, `+role)
	raw := f.call(t, "alice", "GET", path, "", 503)
	f.exec(t, `GRANT SELECT ON `+pair[0]+` TO charter_synthetic_inspection`)
	// Only P05 relations had a direct login grant in the inherited fixture.
	if projection == "lifecycle" || projection == "audit" {
		f.exec(t, `GRANT SELECT ON `+pair[0]+` TO `+role)
	}
	pp10RestoreValidateOutput(t, projection, raw, 503)
	if pp10RestoreTableCount(t, f.e.st.DB, f.ctx, pair[1], f.e.tenant) != before {
		t.Fatal("authority query failure committed a decision")
	}
	add(pp10RestoreRow{Scenario: "source-authority-unavailable-" + projection, Path: projection, Readiness: "ready", HTTPStatus: 503, Qualification: "PASS", Note: "authority-query-error-no-output"})
	for _, fault := range []struct {
		name, body, note string
		deferred         bool
	}{
		{"insert", "RAISE EXCEPTION 'private audit fault';", "audit-insert-failure-no-output", false},
		{"commit", "RAISE EXCEPTION 'private audit fault';", "audit-commit-failure-no-output", true},
		{"suppressed", "RETURN NULL;", "audit-suppressed-no-output", false},
	} {
		before = pp10RestoreTableCount(t, f.e.st.DB, f.ctx, pair[1], f.e.tenant)
		f.exec(t, `CREATE OR REPLACE FUNCTION pp10_restore_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+fault.body+` END $$`)
		if fault.deferred {
			f.exec(t, `CREATE CONSTRAINT TRIGGER pp10_restore_audit_fault AFTER INSERT ON `+pair[1]+` DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pp10_restore_audit_fault()`)
		} else {
			f.exec(t, `CREATE TRIGGER pp10_restore_audit_fault BEFORE INSERT ON `+pair[1]+` FOR EACH ROW EXECUTE FUNCTION pp10_restore_audit_fault()`)
		}
		raw = f.call(t, "alice", "GET", path, "", 503)
		f.exec(t, `DROP TRIGGER pp10_restore_audit_fault ON `+pair[1])
		pp10RestoreValidateOutput(t, projection, raw, 503)
		if pp10RestoreTableCount(t, f.e.st.DB, f.ctx, pair[1], f.e.tenant) != before {
			t.Fatal("audit fault committed a decision")
		}
		add(pp10RestoreRow{Scenario: "source-audit-" + fault.name + "-" + projection, Path: projection, Readiness: "ready", HTTPStatus: 503, Qualification: "PASS", Note: fault.note})
	}
}

func pp10RestoreValidateOutput(t *testing.T, projection, raw string, status int) {
	t.Helper()
	if status == 404 || status == 503 {
		want := pp10RestoreNotFoundBody
		if status == 503 {
			want = pp10RestoreUnavailableBody
		}
		if raw != want {
			t.Fatal("qualification refusal is not exact sanitized error")
		}
		return
	}
	if status != 200 {
		t.Fatal("unexpected HTTP outcome, not a measured refusal")
	}
	switch projection {
	case "membership":
		var doc map[string]string
		if json.Unmarshal([]byte(raw), &doc) != nil || doc["title"] != "fixture title" || doc["body"] != "protected fixture body" || len(doc) != 2 {
			t.Fatal("membership positive differs from exact fictional document")
		}
	case "inspection":
		if raw != inspectionEventBytes {
			t.Fatal("inspection positive differs from exact approved bytes")
		}
	case "lifecycle", "audit":
		var page struct {
			Rows  []map[string]json.RawMessage `json:"rows"`
			Count int                          `json:"count"`
		}
		if json.Unmarshal([]byte(raw), &page) != nil || page.Count != 1 || len(page.Rows) != 1 {
			t.Fatal("positive page must contain one authorized row")
		}
		keys := []string{"hold_id", "state"}
		if projection == "audit" {
			keys = []string{"action", "outcome", "at"}
		}
		if len(page.Rows[0]) != len(keys) {
			t.Fatal("projection exposes unexpected fields")
		}
		for _, k := range keys {
			if page.Rows[0][k] == nil {
				t.Fatal("projection missing required field")
			}
		}
	default:
		t.Fatal("unknown projection")
	}
}
