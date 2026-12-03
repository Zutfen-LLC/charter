package records_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func auditCursor(f *inspectionFixture) int64 {
	f.t.Helper()
	var last int64
	if err := f.pool.QueryRow(context.Background(), `SELECT coalesce(max(audit_id),0) FROM synthetic_inspection_audit`).Scan(&last); err != nil {
		f.t.Fatal(err)
	}
	return last
}

func expectSyntheticRefusal(f *inspectionFixture, after int64, actor, action, outcome, reason, request, grant string) {
	f.t.Helper()
	var all, matched int
	// Read through the independent fixture owner, including the absence of
	// selection digests and untrusted/unauthorized identifiers on refusals.
	err := f.pool.QueryRow(context.Background(), `SELECT count(*), count(*) FILTER (WHERE
		tenant_id=$2 AND matter_id=$3 AND actor_id=$4 AND action=$5 AND outcome=$6 AND to_jsonb(a)->>'reason_class'=$7
		AND coalesce(request_id::text,'')=$8 AND coalesce(grant_id::text,'')=$9 AND selection_digest IS NULL
		AND created_at IS NOT NULL)
		FROM synthetic_inspection_audit a WHERE audit_id>$1`, after, f.tenant, f.m1, f.u[actor], action, outcome, reason, request, grant).Scan(&all, &matched)
	if err != nil || all != 1 || matched != 1 {
		f.t.Fatalf("expected one attributable %s/%s/%s audit, got %d new rows, %d matching: %v", action, outcome, reason, all, matched, err)
	}
}

func TestSyntheticInspectionUseRefusalAudit(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, reason string
		arrange               func(*inspectionFixture, records.SyntheticGrant)
		want                  error
	}{
		{"expired", "deny", "grant_expired", func(f *inspectionFixture, g records.SyntheticGrant) {
			f.exec(`UPDATE synthetic_inspection_requests SET approved_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' WHERE grant_id=$1`, g.ID)
		}, records.ErrNotFound},
		{"revoked", "deny", "grant_revoked", func(f *inspectionFixture, g records.SyntheticGrant) {
			if err := f.api.Revoke(context.Background(), f.principal("erin"), g.ID); err != nil {
				f.t.Fatal(err)
			}
		}, records.ErrNotFound},
		{"authority_invalid", "deny", "authority_invalid", func(f *inspectionFixture, _ records.SyntheticGrant) {
			f.exec(`UPDATE synthetic_preserve_duties SET active=false WHERE actor_id=$1`, f.u["carol"])
		}, records.ErrNotFound},
		{"readback_unavailable", "unknown", "coverage_unavailable", func(f *inspectionFixture, _ records.SyntheticGrant) {
			f.pause = func(context.Context) error { return errors.New("private fixture readback error") }
		}, records.ErrSyntheticUnavailable},
		{"coverage_unverified", "unknown", "coverage_unavailable", func(f *inspectionFixture, _ records.SyntheticGrant) {
			f.exec(`UPDATE holds SET state='pending' WHERE id=$1`, f.in.Hold)
		}, records.ErrNotFound},
		{"selection_changed", "deny", "selection_mismatch", func(f *inspectionFixture, _ records.SyntheticGrant) {
			f.body = `[{"seq":0,"fixture":"changed"}]`
		}, records.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInspection(t)
			r := f.request()
			g := f.approve(r)
			tc.arrange(f, g)
			for range 2 {
				before := auditCursor(f)
				data, err := f.api.Inspect(context.Background(), f.principal("alice"), g.ID)
				if !errors.Is(err, tc.want) || data != nil {
					t.Fatalf("refusal changed status or returned bytes: %v (%d bytes)", err, len(data))
				}
				// A prior refusal audit for the exact grant must not release bytes on retry.
				expectSyntheticRefusal(f, before, "alice", "use", tc.outcome, tc.reason, r.ID, g.ID)
			}
		})
	}
}

func TestSyntheticInspectionScopedOperationRefusalAudit(t *testing.T) {
	ctx := context.Background()
	t.Run("request", func(t *testing.T) {
		f := newInspection(t)
		foreignSelection := f.in
		foreignSelection.Project = f.p2
		before := auditCursor(f)
		if got, err := f.api.Request(ctx, f.principal("carol"), foreignSelection); got != (records.SyntheticRequestResult{}) || !errors.Is(err, records.ErrNotFound) {
			t.Fatalf("wrong project did not fail closed: %v", err)
		}
		expectSyntheticRefusal(f, before, "carol", "request", "deny", "selection_mismatch", "", "")
		f.request()
	})
	t.Run("approve", func(t *testing.T) {
		f := newInspection(t)
		r := f.request()
		before := auditCursor(f)
		if got, err := f.api.Approve(ctx, f.principal("carol"), r.ID, r.Digest); got != (records.SyntheticGrant{}) || !errors.Is(err, records.ErrNotFound) {
			t.Fatalf("self approval did not fail closed: %v", err)
		}
		expectSyntheticRefusal(f, before, "carol", "approve", "deny", "independence_required", "", "")
		f.approve(r)
	})
	t.Run("revoke", func(t *testing.T) {
		f := newInspection(t)
		g := f.approve(f.request())
		next := f.policy
		next.Approvers = []string{f.u["erin"]}
		if _, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, 1, next); err != nil {
			t.Fatal(err)
		}
		before := auditCursor(f)
		if err := f.api.Revoke(ctx, f.principal("alice"), g.ID); !errors.Is(err, records.ErrNotFound) {
			t.Fatalf("unapproved revoke did not fail closed: %v", err)
		}
		expectSyntheticRefusal(f, before, "alice", "revoke", "deny", "authority_invalid", "", "")
		f.inspect(f.principal("alice"), g.ID, true)
	})
	t.Run("policy_edit", func(t *testing.T) {
		f := newInspection(t)
		before := auditCursor(f)
		if rev, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, 2, f.policy); rev != 0 || !errors.Is(err, records.ErrNotFound) {
			t.Fatalf("stale policy edit did not fail closed: rev=%d err=%v", rev, err)
		}
		expectSyntheticRefusal(f, before, "dave", "policy_edit", "deny", "policy_revision_mismatch", "", "")
		if rev, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, 1, f.policy); rev != 2 || err != nil {
			t.Fatalf("refusal changed the live policy revision: rev=%d err=%v", rev, err)
		}
	})
}

func TestSyntheticInspectionExpiryAtReleaseAudit(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	r := f.request()
	g := f.approve(r)
	reviewer := f.principal("alice")
	before := auditCursor(f)
	var expires time.Time
	if err := f.pool.QueryRow(ctx, `UPDATE synthetic_inspection_requests SET expires_at=clock_timestamp()+interval '2 seconds'
		WHERE grant_id=$1 RETURNING expires_at`, g.ID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	reachedReadback := false
	f.pause = func(ctx context.Context) error {
		// The earlier live-grant check passed; advance to the actual release
		// boundary using the same PostgreSQL clock, not a mock or Go sleep.
		_, err := f.pool.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz)`, expires)
		reachedReadback = err == nil
		return err
	}
	if data, err := f.api.Inspect(ctx, reviewer, g.ID); !reachedReadback || !errors.Is(err, records.ErrNotFound) || data != nil {
		t.Fatalf("expiry during readback was not refused at release: readback=%t bytes=%d error=%v", reachedReadback, len(data), err)
	}
	expectSyntheticRefusal(f, before, "alice", "use", "deny", "grant_expired", r.ID, g.ID)
}

func TestSyntheticInspectionRefusalDoesNotCreateFences(t *testing.T) {
	for _, table := range []string{"tenant_protection", "matter_hold_epochs"} {
		t.Run(table, func(t *testing.T) {
			f := newInspection(t)
			r := f.request()
			g := f.approve(r)
			f.exec(`DELETE FROM `+table+` WHERE tenant_id=$1`, f.tenant)
			before := auditCursor(f)
			data, err := f.api.Inspect(context.Background(), f.principal("alice"), g.ID)
			if !errors.Is(err, records.ErrNotFound) || data != nil {
				t.Fatalf("missing fence: got %d bytes and error %v", len(data), err)
			}
			expectSyntheticRefusal(f, before, "alice", "use", "unknown", "coverage_unavailable", r.ID, g.ID)
			var exists bool
			if err := f.pool.QueryRow(context.Background(), `SELECT EXISTS(SELECT FROM `+table+` WHERE tenant_id=$1)`, f.tenant).Scan(&exists); err != nil || exists {
				t.Fatalf("audited refusal bootstrapped a missing fence: %t %v", exists, err)
			}
		})
	}
}

func TestSyntheticInspectionUnscopedRefusalDoesNotAudit(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	r := f.request()
	g := f.approve(r)
	before := auditCursor(f)
	for _, attempt := range []struct{ actor, id string }{
		{"zed", g.ID}, {"bob", g.ID}, {"alice", evidence.NewUUID()}, {"alice", "malformed"},
	} {
		data, err := f.api.Inspect(ctx, f.principal(attempt.actor), attempt.id)
		if !errors.Is(err, records.ErrNotFound) || data != nil {
			t.Fatalf("unscoped use did not fail closed: %v", err)
		}
	}
	if _, err := f.api.Approve(ctx, f.principal("bob"), r.ID, r.Digest); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("unscoped approve: %v", err)
	}
	if err := f.api.Revoke(ctx, f.principal("bob"), g.ID); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("unscoped revoke: %v", err)
	}
	if _, err := f.api.Request(ctx, f.principal("zed"), f.in); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("foreign request: %v", err)
	}
	if after := auditCursor(f); after != before {
		t.Fatalf("unscoped attempts changed audit history: %d -> %d", before, after)
	}
}

func TestSyntheticInspectionAuditFailureRefuses(t *testing.T) {
	for _, tc := range []struct{ name, trigger, body string }{
		{"insert_error", "BEFORE INSERT", "RAISE EXCEPTION 'private fixture audit error'"},
		{"insert_suppressed", "BEFORE INSERT", "RETURN NULL"},
		{"commit_error", "AFTER INSERT", "RAISE EXCEPTION 'private fixture commit error'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInspection(t)
			g := f.approve(f.request())
			before := auditCursor(f)
			f.exec(`CREATE FUNCTION fixture_refusal_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + tc.body + `; END $$`)
			if tc.name == "commit_error" {
				f.exec(`CREATE CONSTRAINT TRIGGER fixture_refusal_audit_fault AFTER INSERT ON synthetic_inspection_audit
					DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.action='use') EXECUTE FUNCTION fixture_refusal_audit_fault()`)
			} else {
				f.exec(`CREATE TRIGGER fixture_refusal_audit_fault ` + tc.trigger + ` ON synthetic_inspection_audit
					FOR EACH ROW WHEN (NEW.action='use') EXECUTE FUNCTION fixture_refusal_audit_fault()`)
			}
			for _, mode := range []string{"allow", "unknown", "deny"} {
				switch mode {
				case "unknown":
					f.omitVersion = true
				case "deny":
					f.omitVersion = false
					f.exec(`UPDATE synthetic_inspection_requests SET approved_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' WHERE grant_id=$1`, g.ID)
				}
				data, err := f.api.Inspect(context.Background(), f.principal("alice"), g.ID)
				if err != records.ErrSyntheticUnavailable || data != nil {
					t.Errorf("%s with broken audit did not return sanitized unavailable: %v (%d bytes)", mode, err, len(data))
				}
			}
			if after := auditCursor(f); after != before {
				t.Fatalf("audit failure changed committed audit history: %d -> %d", before, after)
			}
		})
	}
}
