//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Q-27.6 shared census instrument: same-transaction marker DDL, participant
// registry, closure manifest, outstanding-transaction census, peek-based WAL
// collector and the shared census predicate. The qualifying arm
// (Q-276-CENSUS, pp10continuity_q276_census_drill_test.go) and the
// sensitivity control arm (Q-276-SENSITIVITY-CONTROL,
// pp10continuity_q276_sensitivity_drill_test.go) install this instrument,
// each inside its own fixture schema namespace; they never share state.
//
// Authority: sealed design q276-census-design.md §§2-6, §8; spec verdict
// spec-q276-coverage-r4.md (FULL_COVERAGE_CONFIRMED; its "Conditions binding
// on any execution"); task-c-verdict.json D4 bounded verified-drain scope;
// WAL-FEASIBILITY-PROBE2-20261209T213008Z (binding slot signature, decode
// shapes, readiness-retry rule). Test-only: zero product bytes.
package server

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// q276EffectRelation is one in-scope effect relation and the binding that
// hooks it to the same-transaction marker instrument (design §2/§4(b)).
// EffectRelation enumeration is derived from the pinned source head
// f130b054df800ffd9b823b5818cbc127659e87b1: exactly the synthetic-family
// relations the product write paths mutate (write-path cites; every relation
// is created by the named migration as an ordinary logged table):
//
//	synthetic_inspection_policy_revisions  migrations/0014:12, INSERT internal/records/synthetic_policy.go:180
//	synthetic_inspection_requests          migrations/0014:29, INSERT/UPDATE internal/records/synthetic_grant.go:132,229,316; synthetic_policy.go:186
//	synthetic_inspection_audit             migrations/0014:62, INSERT internal/records/synthetic_audit.go:45; synthetic_grant.go:385; synthetic_policy.go:137
//	synthetic_membership_requests          migrations/0016:25, INSERT internal/records/synthetic_membership.go:252
//	synthetic_membership_grants            migrations/0016:48, INSERT/UPDATE internal/records/synthetic_membership.go:362,419
//	synthetic_membership_audit             migrations/0016:64, INSERT internal/records/synthetic_membership.go:181
//	synthetic_read_requests                migrations/0017:14, INSERT internal/records/synthetic_read_authority.go:163
//	synthetic_read_grants                  migrations/0017:35, INSERT/UPDATE internal/records/synthetic_read_authority.go:280,341
//	synthetic_read_decisions               migrations/0017:51, INSERT internal/records/synthetic_read_authority.go:115
//	synthetic_authority_position           migrations/0018:10, INSERT/UPDATE internal/handoff/handoff.go:430,440; internal/recovery/recovery.go:808,1152
//	synthetic_authority_pending            migrations/0018:20, INSERT/DELETE internal/records/synthetic_transition.go:255,389,607
//	synthetic_grant_invalidations          migrations/0018:40, INSERT internal/recovery/recovery.go:916
//	synthetic_recovery_steps               migrations/0018:52, INSERT internal/recovery/recovery.go:824
//	synthetic_control_acknowledgments      migrations/0018:66, INSERT internal/handoff/handoff.go:443; internal/recovery/recovery.go:1156
//	synthetic_recovery_audit               migrations/0018:84, INSERT internal/recovery/recovery.go:373,1144; internal/handoff/handoff.go:451,543
//	synthetic_fence_pending                migrations/0023:10, INSERT/DELETE internal/records/fence_pending.go:116,210,219
//
// The remaining synthetic relations created by the same migrations
// (synthetic_preserve_duties, synthetic_membership_policies,
// synthetic_membership_documents, synthetic_read_policies) are seeded once by
// the harness before any actor runs and are mutated by no product write path
// at the pinned head (repository-wide write scan; SELECT-only references and
// grants: migrations/0014:100, 0021:15), so they are not effect relations.
// Three of the four are ADDITIONALLY immutability-trigger protected
// (synthetic_membership_policies and synthetic_membership_documents,
// migrations/0016:90-94; synthetic_read_policies, migrations/0017:86).
// synthetic_preserve_duties has NO immutability trigger (migrations/0014
// creates none on it): its exclusion rests solely on the verified
// write-path absence and SELECT-only grants (SPEC r4 F4).
// Per-relation witness semantics (design §2; SPEC r4 F1/F2 fix): witness_id
// carries the relation-appropriate identifying BUSINESS column, so markers
// that one effect transaction writes about the same business object carry a
// COMMON joinable value instead of each relation's own surrogate PK.
// Append-only audit relations therefore witness their business join key:
//   - synthetic_membership_audit witnesses grant_id (migrations/0016:74; the
//     audit INSERT supplies it, synthetic_membership.go:181-183) so the
//     product's single-transaction membership revoke (UPDATE
//     synthetic_membership_grants + audit INSERT, synthetic_membership.go:419-423)
//     produces two markers pairing on the same grant id — the §4(e)(ii) pre-B
//     coupling control is satisfiable;
//   - synthetic_recovery_audit witnesses recovery_id (migrations/0020:3; the
//     drain allow INSERT supplies the exact admission id, recovery.go:373) so
//     the E exact-delta pin compares the marker's witness against that
//     admission id — the D4 "exactly the guarded drain-audit closure marker"
//     pin holds without weakening it to a count.
//
// Extraction is COALESCE-safe by construction: a row whose business column is
// NULL (deny/unknown audit rows carry no grant/recovery id) yields a NULL
// witness_id — stored NULL, read back as ” by q276MarkerTuples — and simply
// never matches a pairing filter. The marker tuple schema and the
// (run, database, xid) + relation/op/witness/actor dedup rule are unchanged.
type q276EffectRelation struct {
	Name          string // relation name inside the fixture schema
	WitnessColumn string // per-relation witness business column carried into the marker as witness_id (see above)
	Class         string // marker effect_class
}

func q276EffectRelations() []q276EffectRelation {
	return []q276EffectRelation{
		{"synthetic_inspection_policy_revisions", "revision", "authority-transition"},
		{"synthetic_inspection_requests", "id", "authority-transition"},
		{"synthetic_inspection_audit", "audit_id", "audit-append"},
		{"synthetic_membership_requests", "id", "authority-transition"},
		{"synthetic_membership_grants", "id", "authority-transition"},
		{"synthetic_membership_audit", "grant_id", "audit-append"}, // SPEC r4 F1: business join key (0016:74), not the bigserial PK
		{"synthetic_read_requests", "id", "authority-transition"},
		{"synthetic_read_grants", "id", "authority-transition"},
		{"synthetic_read_decisions", "id", "decision-ledger"},
		{"synthetic_authority_position", "tenant_id", "authority-transition"},
		{"synthetic_authority_pending", "position", "authority-transition"},
		{"synthetic_grant_invalidations", "grant_id", "authority-transition"},
		{"synthetic_recovery_steps", "step_id", "authority-transition"},
		{"synthetic_control_acknowledgments", "position", "authority-transition"},
		{"synthetic_recovery_audit", "recovery_id", "audit-append"}, // SPEC r4 F2: admission id (0020:3; recovery.go:373), not the bigserial PK
		{"synthetic_fence_pending", "tenant_id", "authority-transition"},
	}
}

// Registry role classes. Lineage identity is role-based from the pre-declared
// registry (never application_name or any caller-supplied string; design §2,
// recovery.go:308-328). The census-owner class is the harness admin/owner DSN
// (a superuser in tests — internal/testdb/testdb.go:102-103; in the drill it is
// the container admin role the probe used for ALTER SYSTEM); it is excluded
// from the old-lineage zero predicate by the D4 custody reading and must
// produce zero in-window markers (read-only observer discipline).
const (
	q276ClassOwner       = "census-owner"
	q276ClassServing     = "old-lineage-serving"
	q276ClassIdentity    = "old-lineage-identity-readonly"
	q276ClassGuarded     = "new-lineage-guarded-closure"
	q276ClassObserver    = "census-observer"
	q276ClassCollector   = "census-collector"
	q276ClassFinal       = "census-final"
	q276ClassOldWriter   = "old-lineage-writer"
	q276TriggerRowPrefix = "q276_row_marker_"
	q276TriggerTruncName = "q276_truncate_marker_"
)

// q276Querier is satisfied by both *pgxpool.Pool and *pgx.Conn, so census
// reads can run against either the owner pool or the fresh independent E
// connection unchanged.
type q276Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func q276Ident(name string) string {
	return pgx.Identifier{name}.Sanitize()
}

func q276Qualified(schema, name string) string {
	return q276Ident(schema) + "." + q276Ident(name)
}

func q276Lit(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// q276RunID derives the per-arm run identity from the fixture schema suffix.
// Each arm provisions its own charter_test_* schema (internal/testdb), so the
// qualifying and sensitivity arms never share a namespace, registry, marker
// set or slot.
func q276RunID(t *testing.T, fx *pp10ContinuityFixture) (runID, schema string) {
	t.Helper()
	schema = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" || !strings.HasPrefix(schema, "charter_test_") {
		t.Fatal("q276 census requires the fixture's isolated charter_test_ schema")
	}
	runID = strings.TrimPrefix(schema, "charter_test_")
	if runID == "" {
		t.Fatal("empty q276 run identity")
	}
	return runID, schema
}

func q276SlotName(runID string) string {
	return "q276_" + runID
}

// q276EnableLogicalWAL establishes wal_level='logical'. ALTER SYSTEM needs
// the container admin role; the drill fixture's CHARTER_TEST_DATABASE_URL is
// exactly that admin/owner DSN (testdb.go:102-103 "a superuser in tests";
// pp10_drill.sh provisions pgA with the private postgres.env and preflights
// as its admin user). Readiness follows the binding probe lesson (v4): the
// FIRST REAL STATEMENT itself is retried until success — never pg_isready
// (PROBE-VERDICT.md, defect v4; PROBE5-LOG.txt lands on attempt 3).
//
// Restart vehicle: the controller's q08-snapshot marker handler performs the
// script stop→start cycle (scripts/pp10_drill.sh:307-318: docker stop, docker
// cp snapshot out, docker start, wait_pg). Disclosed byproduct: that handler
// unconditionally snapshots pgA's data directory into PP10_DRILL_WORK/snaps
// (controller-owned, retained by the controller's own retention rules); this
// row uses the marker purely as the restart vehicle that makes
// ALTER SYSTEM effective. forceRestart is set by the qualifying arm (its
// phase order always restarts) and cleared by the sensitivity arm (which
// skips the restart when the level is already logical from an earlier arm).
func q276EnableLogicalWAL(t *testing.T, owner *pgxpool.Pool, r *drillRig, forceRestart bool) {
	t.Helper()
	ctx := context.Background()
	var level string
	if err := owner.QueryRow(ctx, `SHOW wal_level`).Scan(&level); err != nil {
		t.Fatal(err)
	}
	if level == "logical" && !forceRestart {
		t.Logf("Q276_WAL_LEVEL already=%s (no restart)", level)
		return
	}
	altered := false
	for attempt := 1; attempt <= 60; attempt++ {
		if _, err := owner.Exec(ctx, `ALTER SYSTEM SET wal_level='logical'`); err == nil {
			altered = true
			t.Logf("Q276_WAL_ALTER attempt=%d accepted", attempt)
			break
		} else if attempt == 60 {
			t.Fatalf("ALTER SYSTEM SET wal_level='logical' never accepted: %v", err)
		} else {
			t.Logf("Q276_WAL_ALTER_RETRY attempt=%d err=%v", attempt, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !altered {
		t.Fatal("ALTER SYSTEM SET wal_level='logical' never succeeded")
	}
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	for attempt := 1; attempt <= 60; attempt++ {
		if err := owner.QueryRow(ctx, `SHOW wal_level`).Scan(&level); err == nil && level == "logical" {
			t.Logf("Q276_WAL_LEVEL logical attempt=%d", attempt)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("wal_level never reached logical after restart (last=%q)", level)
}

// q276CreateTwoPhaseSlot creates the persistent two-phase logical slot with
// the EXACT binding signature from the probe: the third positional argument
// is `temporary`, so the named-argument form is required — a positional
// third-true silently creates a session-scoped temporary slot (PROBE-VERDICT
// "Image-specific API signature"; verified live in PROBE5-LOG.txt).
func q276CreateTwoPhaseSlot(t *testing.T, owner *pgxpool.Pool, slot string) {
	t.Helper()
	ctx := context.Background()
	var created, restartLSN string
	// The function's output column is `lsn` (not restart_lsn), and named
	// arguments are REQUIRED here: the third positional parameter is
	// `temporary`, so a positional third-true silently creates a
	// session-scoped temporary slot (PROBE-VERDICT "Image-specific API
	// signature"; verified live in PROBE5-LOG.txt).
	if err := owner.QueryRow(ctx,
		`SELECT slot_name::text, lsn::text FROM pg_create_logical_replication_slot(slot_name := $1::text, plugin := 'test_decoding', temporary := false, twophase := true)`,
		slot).Scan(&created, &restartLSN); err != nil {
		t.Fatalf("two-phase slot creation: %v", err)
	}
	var twoPhase, temporary bool
	var plugin string
	if err := owner.QueryRow(ctx,
		`SELECT two_phase, temporary, plugin FROM pg_replication_slots WHERE slot_name=$1 AND database=current_database()`,
		slot).Scan(&twoPhase, &temporary, &plugin); err != nil {
		t.Fatalf("slot catalog readback: %v", err)
	}
	if created != slot || plugin != "test_decoding" || !twoPhase || temporary || restartLSN == "" {
		t.Fatalf("slot identity mismatch: created=%s plugin=%s two_phase=%t temporary=%t restart_lsn=%s", created, plugin, twoPhase, temporary, restartLSN)
	}
	t.Logf("Q276_SLOT_CREATED %s restart_lsn=%s two_phase=%t temporary=%t", slot, restartLSN, twoPhase, temporary)
}

// q276InstallCensusInstrument installs the test-only DDL inside the fixture
// schema: the marker relation (design §2 tuple + the server-side
// authenticated actor binding), the run config row, the participant registry,
// and one AFTER row trigger plus one AFTER TRUNCATE statement trigger per
// in-scope effect relation. Trigger functions run inside the triggering
// statement's transaction, so each marker commits or aborts with its effect
// and participates in PREPARE TRANSACTION under two-phase commit (spec
// verdict §2). Existing BEFORE immutability triggers on the same relations
// are untouched and unaffected (multiple triggers per event coexist).
func q276InstallCensusInstrument(t *testing.T, owner *pgxpool.Pool, schema, runID, lineageDigest string, generation uint64) {
	t.Helper()
	ctx := context.Background()
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, stmt, args...); err != nil {
			t.Fatalf("q276 census DDL failed: %v (stmt=%.120s)", err, stmt)
		}
	}
	markers := q276Qualified(schema, "q276_census_markers")
	// Closure premise, enforced not defaulted (SPEC r4 F3; coverage verdict
	// §8(i), r3 design:31): TEMP tables and public-schema objects are
	// invisible to BOTH the marker net and the logical stream, so the census
	// is sound only while those capabilities are DENIED to the in-scope
	// actors. TEMPORARY on the database is granted to PUBLIC by default and
	// no migration revokes it, so this test-only install revokes both from
	// PUBLIC on the disposable test database (idempotent; CREATE on schema
	// public is already denied to non-owners on PostgreSQL 15+, kept for
	// robustness). The database-ACL residual is disclosed in both custody
	// contracts with its revert recipe; q276CapabilityDenialViolations then
	// CHECKS the denial premise fail-closed at the baseline, and the manifest
	// snapshot carries the exact per-principal capability rows so the E
	// re-read covers in-window ACL drift. The committed F8 preservation row
	// already probes TEMP capability at runtime and degrades by design when
	// absent ("F8 R2 has no TEMP privilege"), so this residual does not
	// disturb the committed drill suite.
	var dbName string
	if err := owner.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatal(err)
	}
	exec(`REVOKE TEMPORARY ON DATABASE ` + q276Ident(dbName) + ` FROM PUBLIC`)
	exec(`REVOKE CREATE ON SCHEMA ` + q276Ident("public") + ` FROM PUBLIC`)
	exec(`CREATE TABLE ` + markers + ` (
	run_id text NOT NULL,
	tenant_id text,
	old_lineage_digest text NOT NULL,
	database_system_identifier text NOT NULL,
	database_oid oid NOT NULL,
	recovery_generation bigint NOT NULL,
	top_level_xid8 text NOT NULL,
	effect_class text NOT NULL,
	relation text NOT NULL,
	operation text NOT NULL,
	-- Per-relation witness semantics (see q276EffectRelations): the
	-- relation's identifying business column, so same-transaction markers
	-- describing one business object pair on a COMMON joinable value — e.g.
	-- synthetic_membership_audit carries grant_id and
	-- synthetic_recovery_audit carries recovery_id (the admission id). NULL
	-- business column => NULL witness (TRUNCATE markers witness the literal
	-- 'statement'); q276MarkerTuples reads NULL back as ''.
	witness_id text,
	actor_usename text NOT NULL,
	recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
)`)
	config := q276Qualified(schema, "q276_census_config")
	exec(`CREATE TABLE ` + config + ` (
	run_id text NOT NULL,
	old_lineage_digest text NOT NULL,
	recovery_generation bigint NOT NULL,
	system_identifier text NOT NULL,
	installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
)`)
	registry := q276Qualified(schema, "q276_participant_registry")
	exec(`CREATE TABLE ` + registry + ` (
	-- Registry attribution is role-based (usename-keyed); a principal
	-- declared under several classes reduces deterministically to its
	-- lexically smallest class (q276RegistryClasses) so receipt digests are
	-- stable across runs. Marker witness semantics are documented on the
	-- marker relation below and on q276EffectRelations.
	run_id text NOT NULL,
	principal text NOT NULL,
	role_class text NOT NULL,
	application_name text NOT NULL DEFAULT '',
	declared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	PRIMARY KEY (run_id, principal, role_class)
)`)
	events := q276Qualified(schema, "q276_registry_events")
	exec(`CREATE TABLE ` + events + ` (
	run_id text NOT NULL,
	principal text NOT NULL,
	role_class text NOT NULL,
	purpose text NOT NULL,
	top_level_xid8 text NOT NULL,
	recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
)`)
	fn := q276Qualified(schema, "q276_census_marker_fn")
	exec(`CREATE OR REPLACE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $q276fn$
DECLARE
	cfgRunID text;
	cfgDigest text;
	cfgGeneration bigint;
	payload jsonb;
	witness text;
BEGIN
	SELECT run_id, old_lineage_digest, recovery_generation
	  INTO cfgRunID, cfgDigest, cfgGeneration
	  FROM ` + config + ` LIMIT 1;
	IF NOT FOUND THEN
		RAISE EXCEPTION 'q276 census config missing (relation %, op %)', TG_TABLE_NAME, TG_OP;
	END IF;
	IF cfgRunID <> TG_ARGV[1] THEN
		RAISE EXCEPTION 'q276 census config run mismatch: % <> %', cfgRunID, TG_ARGV[1];
	END IF;
	IF TG_OP = 'TRUNCATE' THEN
		payload := NULL;
		witness := 'statement';
	ELSE
		payload := CASE WHEN TG_OP = 'DELETE' THEN to_jsonb(OLD) ELSE to_jsonb(NEW) END;
		IF TG_ARGV[0] IS NULL OR TG_ARGV[0] = '' THEN
			witness := NULL;
		ELSE
			-- COALESCE-safe extraction: ->> is null-safe, so a row whose
			-- per-relation witness business column is NULL (e.g. a deny
			-- audit row without grant_id/recovery_id) witnesses NULL and
			-- never matches a pairing filter (see q276EffectRelations).
			witness := payload ->> TG_ARGV[0];
		END IF;
	END IF;
	INSERT INTO ` + markers + `
		(run_id, tenant_id, old_lineage_digest, database_system_identifier, database_oid,
		 recovery_generation, top_level_xid8, effect_class, relation, operation, witness_id, actor_usename)
	VALUES
		(cfgRunID, payload ->> 'tenant_id', cfgDigest,
		 (SELECT system_identifier::text FROM pg_control_system()),
		 (SELECT oid FROM pg_database WHERE datname = current_database()),
		 cfgGeneration, pg_current_xact_id()::text,
		 TG_ARGV[2], TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP, witness, current_user);
	RETURN NULL;
END;
$q276fn$`)
	// The marker write runs with the EFFECT transaction's privileges (trigger
	// functions are not SECURITY DEFINER), so the two authenticated writer
	// groups need INSERT on the marker relation and SELECT on the config row
	// the trigger function reads (SECURITY INVOKER read runs as the effect's
	// user — without this grant a real serving/guarded effect transaction
	// fails inside the trigger with 42501, validated live on pmr4-q276-fix;
	// the identity role stays read-only and never writes an in-scope relation).
	exec(`GRANT INSERT ON ` + markers + ` TO charter_synthetic_inspection, charter_synthetic_recovery`)
	exec(`GRANT SELECT ON ` + config + ` TO charter_synthetic_inspection, charter_synthetic_recovery`)
	var systemID string
	if err := owner.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&systemID); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO `+config+` (run_id, old_lineage_digest, recovery_generation, system_identifier) VALUES ($1,$2,$3,$4)`, runID, lineageDigest, generation, systemID)
	for _, rel := range q276EffectRelations() {
		qualified := q276Qualified(schema, rel.Name)
		exec(`CREATE TRIGGER ` + q276Ident(q276TriggerRowPrefix+rel.Name) + ` AFTER INSERT OR UPDATE OR DELETE ON ` + qualified +
			` FOR EACH ROW EXECUTE FUNCTION ` + fn + `(` + q276Lit(rel.WitnessColumn) + `, ` + q276Lit(runID) + `, ` + q276Lit(rel.Class) + `)`)
		exec(`CREATE TRIGGER ` + q276Ident(q276TriggerTruncName+rel.Name) + ` AFTER TRUNCATE ON ` + qualified +
			` FOR EACH STATEMENT EXECUTE FUNCTION ` + fn + `('', ` + q276Lit(runID) + `, ` + q276Lit(rel.Class) + `)`)
	}
	var installed int
	if err := owner.QueryRow(ctx,
		`SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=$1 AND (t.tgname LIKE 'q276\_%') AND NOT t.tgisinternal`, schema).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if want := 2 * len(q276EffectRelations()); installed != want {
		t.Fatalf("q276 trigger install count=%d want=%d", installed, want)
	}
}

// q276Participant declares one authenticated principal in the run registry
// before any in-scope actor starts (design §2/§4(e)(iv)).
type q276Participant struct {
	Principal string
	Class     string
	AppName   string
}

func q276DeclareParticipants(t *testing.T, owner *pgxpool.Pool, schema, runID string, participants []q276Participant) {
	t.Helper()
	for _, p := range participants {
		if _, err := owner.Exec(context.Background(),
			`INSERT INTO `+q276Qualified(schema, "q276_participant_registry")+` (run_id, principal, role_class, application_name) VALUES ($1,$2,$3,$4)`,
			runID, p.Principal, p.Class, p.AppName); err != nil {
			t.Fatal(err)
		}
	}
}

// q276RegistryClasses returns principal→role_class rows for attribution.
// Deterministic under multi-class principals (the census owner is declared
// under four classes): rows are read ordered by (principal, role_class) and a
// principal reduces to its lexically SMALLEST class, so the returned map —
// and therefore the receipt's manifest_digest — is stable across runs and
// independent of row order (QUALITY r4 F3). Assertion behavior is unchanged:
// the census is fail-closed on any owner-class in-window marker regardless of
// which class a multi-class principal reduces to.
func q276RegistryClasses(t *testing.T, q q276Querier, schema, runID string) map[string]string {
	t.Helper()
	rows, err := q.Query(context.Background(),
		`SELECT principal, role_class FROM `+q276Qualified(schema, "q276_participant_registry")+` WHERE run_id=$1 ORDER BY principal, role_class`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	classes := map[string]string{}
	for rows.Next() {
		var principal, class string
		if err := rows.Scan(&principal, &class); err != nil {
			t.Fatal(err)
		}
		if existing, ok := classes[principal]; !ok || class < existing {
			classes[principal] = class
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return classes
}

// q276TxBeginner is satisfied by both *pgxpool.Pool and *pgx.Conn, so a
// closure write plus its registry event can commit in ONE transaction with
// the event bound to the write's exact top-level xid.
type q276TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// q276ClosureWriteWithEvent performs one deliberate census-owner closure
// write and records the registry event inside the SAME transaction, binding
// the event to pg_current_xact_id() of the write itself (design §4(a)/(e)(iv):
// WAL reconciliation pairs registry-declared closure writes by xid).
func q276ClosureWriteWithEvent(t *testing.T, q q276TxBeginner, writeStmt string, writeArgs []any, schema, runID, purpose string) {
	t.Helper()
	ctx := context.Background()
	tx, err := q.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if _, err := tx.Exec(ctx, writeStmt, writeArgs...); err != nil {
		t.Fatalf("closure write failed: %v (stmt=%.120s)", err, writeStmt)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO `+q276Qualified(schema, "q276_registry_events")+` (run_id, principal, role_class, purpose, top_level_xid8)
		 VALUES ($1,$2,$3,$4,pg_current_xact_id()::text)`,
		runID, q276ClassOwner, q276ClassOwner, purpose); err != nil {
		t.Fatalf("closure registry event failed: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	committed = true
}

// q276MarkerTupleKey is the canonical dedup/effect identity: (run, database,
// xid8) refined to relation/operation/witness granularity so exact-tuple
// compares detect partial-marker tampering (design §2 dedup, tightened for
// the E compare; the tightening only ever makes the census stricter).
func q276MarkerTupleKey(runID, systemID, xid, class, relation, operation, witness, actor string) string {
	return strings.Join([]string{runID, systemID, xid, class, relation, operation, witness, actor}, "\x1f")
}

// q276MarkerTuples reads the full marker set, unfiltered, as sorted canonical
// tuples (the tuple set, not counts; design §4).
func q276MarkerTuples(t *testing.T, q q276Querier, schema string) []string {
	t.Helper()
	rows, err := q.Query(context.Background(),
		`SELECT run_id, coalesce(tenant_id,''), old_lineage_digest, database_system_identifier, database_oid::text,
		        recovery_generation::text, top_level_xid8, effect_class, relation, operation,
		        coalesce(witness_id,''), actor_usename
		 FROM `+q276Qualified(schema, "q276_census_markers"))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	tuples := []string{}
	for rows.Next() {
		var runID, tenant, digest, systemID, dbOID, generation, xid, class, relation, operation, witness, actor string
		if err := rows.Scan(&runID, &tenant, &digest, &systemID, &dbOID, &generation, &xid, &class, &relation, &operation, &witness, &actor); err != nil {
			t.Fatal(err)
		}
		tenantField := strings.Join([]string{runID, tenant, digest, systemID, dbOID, generation, xid, class, relation, operation, witness, actor}, "\x1f")
		key := q276MarkerTupleKey(runID, systemID, xid, class, relation, operation, witness, actor)
		if !seen[key] {
			seen[key] = true
			tuples = append(tuples, tenantField)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(tuples)
	return tuples
}

// q276Manifest is the closure manifest snapshot (r3 design:29/31): role
// attributes, effective table privileges on the instrumented relations,
// schema capabilities, SECURITY DEFINER inventory, trigger enablement states
// and SET ROLE reach, each as exact sorted canonical rows.
type q276Manifest struct {
	RoleAttrs    string
	TableACL     string
	SchemaACL    string
	DatabaseACL  string // per-principal effective TEMPORARY capability on this database (SPEC r4 F3 inventory)
	PublicACL    string // per-principal effective CREATE capability on schema public (SPEC r4 F3 inventory)
	SecDef       string
	TriggerState string
	SetRole      string
}

func q276ManifestSnapshot(t *testing.T, q q276Querier, schema string, principals []string) q276Manifest {
	t.Helper()
	ctx := context.Background()
	var m q276Manifest
	if err := q.QueryRow(ctx,
		`SELECT string_agg(rolname||'|'||rolsuper::text||'|'||rolcreaterole::text||'|'||rolcanlogin::text||'|'||rolreplication::text, E'\n' ORDER BY rolname)
		 FROM pg_roles WHERE rolname = ANY($1)`, principals).Scan(&m.RoleAttrs); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(relation||'|'||grantee||'|'||privilege_type, E'\n' ORDER BY relation, grantee, privilege_type), '')
		 FROM (
		   SELECT c.relname AS relation, gr.grantee AS grantee, gr.privilege_type
		   FROM information_schema.role_table_grants gr
		   JOIN pg_class c ON c.relname = gr.table_name
		   JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = gr.table_schema
		   WHERE n.nspname=$1 AND c.relname IN (SELECT unnest($2::text[]))
		 ) s`, schema, relationNames()).Scan(&m.TableACL); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(grantee||'|'||privilege_type, E'\n' ORDER BY grantee, privilege_type), '')
		 FROM (
		   SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee, a.privilege_type
		   FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) AS a
		   WHERE n.nspname=$1
		 ) s`, schema).Scan(&m.SchemaACL); err != nil {
		t.Fatal(err)
	}
	// Database/public capability inventories (SPEC r4 F3): the exact
	// per-principal effective TEMP and public-CREATE capabilities. These rows
	// are carried by BOTH the baseline snapshot and the E re-read, so any
	// in-window ACL drift is a manifest diff (fail-closed) — the TEMP and
	// public-CREATE premises that the decode-gap closure rests on are
	// recorded, not defaulted. The 3-ARGUMENT has_database_privilege form is
	// required: the 2-arg (text,text) overload interprets its first argument
	// as a DATABASE name (validated live on pmr4-q276-fix), not a role.
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(p||'|'||has_database_privilege(p, current_database(), 'TEMP')::text, E'\n' ORDER BY p), '')
		 FROM (SELECT unnest($1::text[]) AS p) s`, principals).Scan(&m.DatabaseACL); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(p||'|'||has_schema_privilege(p,'public','CREATE')::text, E'\n' ORDER BY p), '')
		 FROM (SELECT unnest($1::text[]) AS p) s`, principals).Scan(&m.PublicACL); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(proname, E'\n' ORDER BY proname), '')
		 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		 WHERE n.nspname=$1 AND p.prosecdef`, schema).Scan(&m.SecDef); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(c.relname||'|'||t.tgname||'|'||t.tgenabled::text, E'\n' ORDER BY c.relname, t.tgname), '')
		 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=$1 AND NOT t.tgisinternal`, schema).Scan(&m.TriggerState); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRow(ctx,
		`SELECT coalesce(string_agg(member_role||'|'||target_role, E'\n' ORDER BY member_role, target_role), '')
		 FROM (
		   SELECT pg_get_userbyid(am.member) AS member_role, pg_get_userbyid(am.roleid) AS target_role
		   FROM pg_auth_members am
		   WHERE pg_get_userbyid(am.member) = ANY($1)
		 ) s`, principals).Scan(&m.SetRole); err != nil {
		t.Fatal(err)
	}
	return m
}

func relationNames() []string {
	rels := q276EffectRelations()
	names := make([]string, 0, len(rels))
	for _, rel := range rels {
		names = append(names, rel.Name)
	}
	return names
}

func (m q276Manifest) canonical() []string {
	out := []string{}
	appendAll := func(label string, rows []string) {
		for _, row := range rows {
			out = append(out, label+"|"+row)
		}
	}
	appendAll("role", splitRows(m.RoleAttrs))
	appendAll("acl", splitRows(m.TableACL))
	appendAll("schema", splitRows(m.SchemaACL))
	appendAll("dbtemp", splitRows(m.DatabaseACL))
	appendAll("pubcreate", splitRows(m.PublicACL))
	appendAll("secdef", splitRows(m.SecDef))
	appendAll("trigger", splitRows(m.TriggerState))
	appendAll("setrole", splitRows(m.SetRole))
	sort.Strings(out)
	return out
}

func splitRows(aggregated string) []string {
	if aggregated == "" {
		return nil
	}
	return strings.Split(aggregated, "\n")
}

// q276ManifestDiff returns the per-part exact-tuple differences (a=baseline,
// b=re-read). Empty means the closure state is bit-identical.
func q276ManifestDiff(a, b q276Manifest) []string {
	ca, cb := a.canonical(), b.canonical()
	set := map[string]int{}
	for _, row := range ca {
		set[row]++
	}
	for _, row := range cb {
		set[row]--
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	diff := []string{}
	for _, key := range keys {
		if set[key] > 0 {
			diff = append(diff, "lost:"+key)
		} else if set[key] < 0 {
			diff = append(diff, "gained:"+key)
		}
	}
	return diff
}

// q276OutstandingCensus mirrors the product transactionCensus join exactly
// (internal/recovery/recovery.go:316-328, same prefix seam semantics), so the
// census assertion is equivalent to the drain's own refusal condition.
func q276OutstandingCensus(t *testing.T, q q276Querier) (prepared, open int) {
	t.Helper()
	ctx := context.Background()
	if err := q.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&prepared); err != nil {
		t.Fatal(err)
	}
	query := `SELECT count(*) FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.locktype='virtualxid' AND l.mode='ExclusiveLock' AND l.pid<>pg_backend_pid() AND a.datname=current_database() AND a.usename IS NOT NULL AND coalesce(a.application_name,'') NOT LIKE $1`
	if err := q.QueryRow(ctx, query, "charter_test_%").Scan(&open); err != nil {
		t.Fatal(err)
	}
	return prepared, open
}

// q276SessionReport classifies every client backend of this database against
// the registry ("every unexplained entry = stop", r3 design:31) and counts
// the old-lineage serving sessions (zero after the barrier).
type q276SessionReport struct {
	Unaccounted  []string
	ServingCount int
	Classes      map[string]int
}

func q276SessionReportRead(t *testing.T, q q276Querier, registry map[string]string) q276SessionReport {
	t.Helper()
	rows, err := q.Query(context.Background(),
		`SELECT usename, coalesce(application_name,'') FROM pg_stat_activity
		 WHERE datname=current_database() AND backend_type='client backend' AND usename IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	report := q276SessionReport{Classes: map[string]int{}}
	for rows.Next() {
		var usename, appName string
		if err := rows.Scan(&usename, &appName); err != nil {
			t.Fatal(err)
		}
		class, ok := registry[usename]
		if !ok {
			report.Unaccounted = append(report.Unaccounted, usename+"|"+appName)
			continue
		}
		report.Classes[class]++
		if class == q276ClassServing {
			report.ServingCount++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(report.Unaccounted)
	return report
}

// q276CapabilityDenialViolations asserts, explicitly, the r3 design:31 closure
// capability set for the in-scope actors: no superuser/createrole/replication
// attribute, no TRUNCATE on any in-scope relation, no CREATE on the fixture
// schema, no SECURITY DEFINER routine, and SET ROLE reach exactly equal to
// the declared group memberships. The identity role is additionally denied
// every write on every in-scope relation (read-only observer-adjacent
// principal). It also asserts the decode-gap closure premise (SPEC r4 F3;
// coverage §8(i)): TEMPORARY on the database and CREATE on schema public are
// DENIED for every in-scope principal — including the guarded closure writer,
// whose drain write is the pinned E delta — because temp/public-schema writes
// are invisible to both the marker net and the logical stream. The instrument
// install revokes both from PUBLIC (see q276InstallCensusInstrument); these
// assertions CHECK that premise fail-closed instead of defaulting it.
func q276CapabilityDenialViolations(t *testing.T, q q276Querier, schema string, servingRole, identityRole, guardedRole string) []string {
	t.Helper()
	ctx := context.Background()
	violations := []string{}
	addf := func(format string, args ...any) {
		violations = append(violations, fmt.Sprintf(format, args...))
	}
	actors := []string{servingRole, identityRole, "charter_synthetic_inspection", "charter_synthetic_recovery"}
	for _, actor := range actors {
		var rolsuper, createRole, replication bool
		if err := q.QueryRow(ctx, `SELECT rolsuper, rolcreaterole, rolreplication FROM pg_roles WHERE rolname=$1`, actor).Scan(&rolsuper, &createRole, &replication); err != nil {
			addf("role %s unreadable: %v", actor, err)
			continue
		}
		if rolsuper || createRole || replication {
			addf("role %s carries elevation attributes (super=%t createrole=%t replication=%t)", actor, rolsuper, createRole, replication)
		}
		for _, rel := range q276EffectRelations() {
			var truncate bool
			if err := q.QueryRow(ctx, `SELECT has_table_privilege($1, $2, 'TRUNCATE')`, actor, rel.Name).Scan(&truncate); err != nil {
				addf("truncate capability query failed for %s.%s: %v", actor, rel.Name, err)
				continue
			}
			if truncate {
				addf("role %s holds TRUNCATE on %s", actor, rel.Name)
			}
		}
	}
	var createCount int
	// information_schema.schema_privileges does not exist on PostgreSQL 16
	// (validated live on pmr4-q276-fix, SQLSTATE 42P01); the fixture-schema
	// CREATE inventory reads the exact pg_namespace ACL instead.
	if err := q.QueryRow(ctx,
		`SELECT count(*) FROM (
		   SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee, a.privilege_type
		   FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) AS a
		   WHERE n.nspname=$1
		 ) s WHERE s.privilege_type='CREATE' AND s.grantee IN ($2,$3,$4,$5)`,
		schema, servingRole, identityRole, "charter_synthetic_inspection", "charter_synthetic_recovery").Scan(&createCount); err != nil {
		addf("schema capability query failed: %v", err)
	} else if createCount != 0 {
		addf("in-scope actor holds CREATE on the fixture schema (count=%d)", createCount)
	}
	// TEMP/public-CREATE denial premise (SPEC r4 F3): every in-scope principal
	// must hold NEITHER capability — a temp or public-schema write would leave
	// no marker and no decoded stream record. TEMP uses the 3-ARGUMENT
	// has_database_privilege form: the 2-arg (text,text) overload interprets
	// its first argument as a DATABASE name (validated live on pmr4-q276-fix).
	for _, actor := range []string{servingRole, identityRole, guardedRole, "charter_synthetic_inspection", "charter_synthetic_recovery"} {
		var tempCapability bool
		if err := q.QueryRow(ctx, `SELECT has_database_privilege($1, current_database(), 'TEMP')`, actor).Scan(&tempCapability); err != nil {
			addf("TEMP capability query failed for %s: %v", actor, err)
		} else if tempCapability {
			addf("role %s holds TEMPORARY on the database (temp writes are invisible to markers and the stream)", actor)
		}
		var publicCreate bool
		if err := q.QueryRow(ctx, `SELECT has_schema_privilege($1, 'public', 'CREATE')`, actor).Scan(&publicCreate); err != nil {
			addf("public CREATE capability query failed for %s: %v", actor, err)
		} else if publicCreate {
			addf("role %s holds CREATE on the public namespace", actor)
		}
	}
	// SECURITY DEFINER inventory: the fixture schema's prosecdef set is
	// asserted against the EXACT migration-seeded evidence-budget set
	// (migrations/0006_governed_budget.sql, 0007_budget_exposure.sql,
	// 0013_reservation_turn_identity.sql) — any unexplained entry stops the
	// run (r3 design:31). Drift in this inventory is separately detected by
	// the manifest re-read. An effect routed through a prosecdef function
	// still fires the same-transaction row trigger on the affected relation,
	// and its marker carries the definer's authenticated role, so the
	// qualifying arm's exact delta assertion (exactly the guarded drain-audit
	// marker) fails the run on any such in-window effect.
	knownSecDef := map[string]bool{
		"evidence_budget_hold_exposure": true, "evidence_budget_mark_dispatch": true,
		"evidence_budget_note_overrun": true, "evidence_budget_release_unmarked": true,
		"evidence_budget_reserve": true, "evidence_budget_set_policy": true,
		"evidence_budget_settle": true, "evidence_budget_summary": true,
	}
	secDefRows, err := q.Query(ctx,
		`SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND p.prosecdef ORDER BY 1`,
		schema)
	if err != nil {
		addf("SECURITY DEFINER inventory query failed: %v", err)
	} else {
		for secDefRows.Next() {
			var name string
			if err := secDefRows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			if !knownSecDef[name] {
				addf("unexplained SECURITY DEFINER routine %s in the fixture schema", name)
			}
		}
		if err := secDefRows.Err(); err != nil {
			t.Fatal(err)
		}
		secDefRows.Close()
	}
	expectedMembership := map[string][]string{
		servingRole:                    {"charter_synthetic_inspection"},
		identityRole:                   {},
		"charter_synthetic_inspection": {},
		"charter_synthetic_recovery":   {},
	}
	for actor, want := range expectedMembership {
		rows, err := q.Query(ctx, `SELECT pg_get_userbyid(roleid) FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=$1) ORDER BY 1`, actor)
		if err != nil {
			addf("membership query failed for %s: %v", actor, err)
			continue
		}
		got := []string{}
		for rows.Next() {
			var target string
			if err := rows.Scan(&target); err != nil {
				t.Fatal(err)
			}
			got = append(got, target)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		sort.Strings(got)
		wantSorted := append([]string(nil), want...)
		sort.Strings(wantSorted)
		if strings.Join(got, ",") != strings.Join(wantSorted, ",") {
			addf("role %s SET ROLE reach %v != declared %v", actor, got, wantSorted)
		}
	}
	var identityWriteViolations int
	checks := 0
	for _, rel := range q276EffectRelations() {
		for _, priv := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
			var allowed bool
			if err := q.QueryRow(ctx, `SELECT has_table_privilege($1, $2, $3)`, identityRole, rel.Name, priv).Scan(&allowed); err != nil {
				addf("identity write-capability query failed for %s.%s: %v", identityRole, rel.Name, err)
				continue
			}
			checks++
			if allowed {
				identityWriteViolations++
				addf("identity role %s holds %s on %s", identityRole, priv, rel.Name)
			}
		}
	}
	if checks != 4*len(q276EffectRelations()) {
		addf("identity write-capability matrix incomplete (%d checks)", checks)
	}
	if identityWriteViolations != 0 {
		addf("identity write-capability matrix found %d violations", identityWriteViolations)
	}
	sort.Strings(violations)
	return violations
}

// q276WalRecord is one decoded change row from the logical slot.
type q276WalRecord struct {
	LSN  string `json:"lsn"`
	XID  string `json:"xid"`
	Data string `json:"data"`
}

// pp10Q276ParseLSN parses PostgreSQL's "hi/lo" hexadecimal LSN text into a
// comparable integer. It returns ok=false for anything that is not exactly
// two non-empty hex groups (fail-closed ordering).
func pp10Q276ParseLSN(lsn string) (uint64, bool) {
	parts := strings.SplitN(lsn, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, false
	}
	hi, err := fmt.Sscanf(parts[0], "%x", new(uint64))
	if err != nil || hi != 1 {
		return 0, false
	}
	lo, err := fmt.Sscanf(parts[1], "%x", new(uint64))
	if err != nil || lo != 1 {
		return 0, false
	}
	var hiV, loV uint64
	_, _ = fmt.Sscanf(parts[0], "%x", &hiV)
	_, _ = fmt.Sscanf(parts[1], "%x", &loV)
	return hiV<<32 | loV, true
}

// q276PeekSlot pulls every retained decoded record newer than afterLSN via
// pg_logical_slot_peek_changes. PEEK never consumes or advances the slot, so
// the slot stays a complete record of the window (packet: "choose peek-based
// collection so the slot stays a complete record"). POSITIONAL arguments are
// required: unlike pg_create_logical_replication_slot, the decoding and drop
// functions carry no pg_proc argument names, so named notation fails to
// resolve on this image (validated live on pmr4-q276-ddl; see the DDL
// validation receipt).
func q276PeekSlot(t *testing.T, q q276Querier, slot, afterLSN string) ([]q276WalRecord, string) {
	t.Helper()
	rows, err := q.Query(context.Background(),
		`SELECT lsn::text, xid::text, data FROM pg_logical_slot_peek_changes($1::text, NULL, NULL)`, slot)
	if err != nil {
		t.Fatalf("slot peek: %v", err)
	}
	defer rows.Close()
	floor, ok := pp10Q276ParseLSN(afterLSN)
	if !ok {
		t.Fatalf("census window floor LSN %q unparseable", afterLSN)
	}
	records := []q276WalRecord{}
	maxLSN := afterLSN
	for rows.Next() {
		var rec q276WalRecord
		if err := rows.Scan(&rec.LSN, &rec.XID, &rec.Data); err != nil {
			t.Fatal(err)
		}
		value, ok := pp10Q276ParseLSN(rec.LSN)
		if !ok {
			t.Fatalf("decoded record carries unparseable LSN %q", rec.LSN)
		}
		if value <= floor {
			continue
		}
		records = append(records, rec)
		if maxValue, ok := pp10Q276ParseLSN(maxLSN); !ok || value > maxValue {
			maxLSN = rec.LSN
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return records, maxLSN
}

// Decode shapes are the binding probe observations (PROBE5-LOG.txt):
// ordinary commits decode as `BEGIN <xid>` / `COMMIT <xid>` pairs and
// two-phase outcomes as `PREPARE TRANSACTION '<gid>', txid <xid>` /
// `COMMIT PREPARED '<gid>', txid <xid>` with the same txid. Catalog-only
// commits decode as empty BEGIN/COMMIT pairs (probe v5: the CREATE TABLE
// transaction).
var (
	q276ReCommit         = regexp.MustCompile(`^COMMIT (\d+)$`)
	q276RePrepare        = regexp.MustCompile(`^PREPARE TRANSACTION '([^']+)', txid (\d+)$`)
	q276ReCommitPrepared = regexp.MustCompile(`^COMMIT PREPARED '([^']+)', txid (\d+)$`)
)

// q276TwoPhaseEvent is one decoded PREPARE/COMMIT PREPARED with its GID and
// top-level txid pairing.
type q276TwoPhaseEvent struct {
	GID string
	XID string
}

// pp10Q276DecodeStream extracts commit and two-phase records from decoded
// lines. Both arms reconcile through this single parser.
func pp10Q276DecodeStream(records []q276WalRecord) (commits []string, prepares, commitPrepared []q276TwoPhaseEvent) {
	for _, rec := range records {
		for _, line := range strings.Split(rec.Data, "\n") {
			line = strings.TrimSpace(line)
			if m := q276ReCommit.FindStringSubmatch(line); m != nil {
				commits = append(commits, m[1])
				continue
			}
			if m := q276RePrepare.FindStringSubmatch(line); m != nil {
				prepares = append(prepares, q276TwoPhaseEvent{GID: m[1], XID: m[2]})
				continue
			}
			if m := q276ReCommitPrepared.FindStringSubmatch(line); m != nil {
				commitPrepared = append(commitPrepared, q276TwoPhaseEvent{GID: m[1], XID: m[2]})
			}
		}
	}
	return commits, prepares, commitPrepared
}

// q276WalCollector is the independent collector: its own connection, its own
// registry-declared application identity, never the old-lineage actor
// credentials and never the drain/fencing connection. It peeks at bounded
// intervals and emits each interval's new raw decoded records to t.Output in
// bounded chunks (T.Log is documented safe for concurrent use); the slot is
// never consumed, so retention is bounded only by the run and released by the
// row's first-registered cleanup (slot drop). Logical-decoding SQL functions
// require the superuser, so the collector authenticates with the harness
// census-owner credential over a dedicated session; lineage attribution never
// rests on WAL (which carries no login role), only on markers plus the
// registry (design §6).
type q276WalCollector struct {
	mu       sync.Mutex
	records  []q276WalRecord
	lastLSN  string
	conn     *pgx.Conn
	slot     string
	stop     chan struct{}
	stopped  sync.WaitGroup
	interval time.Duration
}

func q276StartCollector(t *testing.T, schema, slot string, interval time.Duration) *q276WalCollector {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("collector connection config: %v", err)
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = "charter_test_q276_collector_" + slot
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("collector connection: %v", err)
	}
	c := &q276WalCollector{lastLSN: "0/0", conn: conn, slot: slot, stop: make(chan struct{}), interval: interval}
	c.stopped.Add(1)
	go func() {
		defer c.stopped.Done()
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			select {
			case <-c.stop:
				return
			case <-ticker.C:
				records, maxLSN, err := c.pull()
				if err != nil {
					t.Logf("Q276_WAL_COLLECTOR_ERROR %v", err)
					return
				}
				if len(records) == 0 {
					continue
				}
				c.mu.Lock()
				c.records = append(c.records, records...)
				c.lastLSN = maxLSN
				c.mu.Unlock()
				for _, chunk := range q276ChunkRecords(records) {
					t.Logf("Q276_WAL_RAW %s", chunk)
				}
			}
		}
	}()
	t.Cleanup(c.Stop)
	return c
}

func (c *q276WalCollector) pull() ([]q276WalRecord, string, error) {
	rows, err := c.conn.Query(context.Background(),
		`SELECT lsn::text, xid::text, data FROM pg_logical_slot_peek_changes($1::text, NULL, NULL)`, c.slot)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	floor, ok := pp10Q276ParseLSN(c.lastLSN)
	if !ok {
		return nil, "", fmt.Errorf("collector floor LSN %q unparseable", c.lastLSN)
	}
	records := []q276WalRecord{}
	maxLSN := c.lastLSN
	for rows.Next() {
		var rec q276WalRecord
		if err := rows.Scan(&rec.LSN, &rec.XID, &rec.Data); err != nil {
			return nil, "", err
		}
		value, ok := pp10Q276ParseLSN(rec.LSN)
		if !ok {
			return nil, "", fmt.Errorf("decoded record carries unparseable LSN %q", rec.LSN)
		}
		if value <= floor {
			continue
		}
		records = append(records, rec)
		if maxValue, ok := pp10Q276ParseLSN(maxLSN); !ok || value > maxValue {
			maxLSN = rec.LSN
		}
	}
	return records, maxLSN, rows.Err()
}

func (c *q276WalCollector) Stop() {
	c.mu.Lock()
	already := c.stop == nil
	if !already {
		close(c.stop)
		c.stop = nil
	}
	c.mu.Unlock()
	if !already {
		c.stopped.Wait()
	}
	_ = c.conn.Close(context.Background())
}

// Snapshot returns a copy of every record collected so far.
func (c *q276WalCollector) Snapshot() []q276WalRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]q276WalRecord(nil), c.records...)
}

// q276ChunkRecords bounds each evidence line so t.Output stays line-oriented.
func q276ChunkRecords(records []q276WalRecord) []string {
	chunks := []string{}
	current := ""
	for _, rec := range records {
		line := rec.LSN + "|" + rec.XID + "|" + strings.ReplaceAll(strings.ReplaceAll(rec.Data, "\n", "\\n"), "\t", " ")
		if current != "" && len(current)+len(line)+1 > 3000 {
			chunks = append(chunks, current)
			current = line
			continue
		}
		if current != "" {
			current += "\t"
		}
		current += line
	}
	if current != "" {
		chunks = append(chunks, current)
	}
	return chunks
}

// q276DumpWalEvidence writes the raw decoded stream next to the drill
// results (the driver out dir artifact pattern used by the MEASURE row's
// exclusive receipt file), mode 0600, exclusive create.
func q276DumpWalEvidence(t *testing.T, r *drillRig, rowID string, records []q276WalRecord) {
	t.Helper()
	if r.results == "" {
		return
	}
	var builder strings.Builder
	for _, rec := range records {
		builder.WriteString(rec.LSN + "|" + rec.XID + "|" + rec.Data + "\n")
	}
	path := filepath.Join(filepath.Dir(r.results), "q276-wal-raw-"+strings.ToLower(strings.TrimPrefix(rowID, "Q-276-"))+".txt")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Errorf("q276 WAL evidence artifact: %v", err)
		return
	}
	if _, err = file.WriteString(builder.String()); err != nil {
		_ = file.Close()
		t.Errorf("q276 WAL evidence write: %v", err)
		return
	}
	if err = file.Close(); err != nil {
		t.Errorf("q276 WAL evidence close: %v", err)
		return
	}
	t.Logf("Q276_WAL_EVIDENCE_PATH %s records=%d", path, len(records))
}

// q276FreshConn opens an independent census connection (fresh, READ
// COMMITTED, unfiltered) with a registry-declared application identity. The
// default PostgreSQL isolation (READ COMMITTED) is asserted, not assumed.
func q276FreshConn(t *testing.T, schema, appName string) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("census connection config: %v", err)
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = appName
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("census connection: %v", err)
	}
	var isolation string
	if err := conn.QueryRow(context.Background(), `SHOW transaction_isolation`).Scan(&isolation); err != nil {
		_ = conn.Close(context.Background())
		t.Fatal(err)
	}
	if isolation != "read committed" {
		_ = conn.Close(context.Background())
		t.Fatalf("census connection isolation=%s want=read committed", isolation)
	}
	return conn
}

// q276CleanupConn opens a fresh owner connection for the final cleanup (the
// fixture pools may already be closed when the last-registered cleanup runs).
func q276CleanupConn(t *testing.T) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("cleanup connection config: %v", err)
	}
	cfg.RuntimeParams["application_name"] = "charter_test_q276_cleanup"
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("cleanup connection: %v", err)
	}
	return conn
}

// q276DropSlotAndVerify drops the run's slot and reads its absence back, so
// WAL retention is bounded by the run (design §6 disk risk).
func q276DropSlotAndVerify(t *testing.T, conn *pgx.Conn, slot string) bool {
	t.Helper()
	ctx := context.Background()
	// Positional: pg_drop_replication_slot carries no pg_proc argument names
	// on this image, so named notation does not resolve (validated live; see
	// the DDL validation receipt).
	if _, err := conn.Exec(ctx, `SELECT pg_drop_replication_slot($1::text)`, slot); err != nil {
		t.Errorf("q276 slot drop: %v", err)
		return false
	}
	var remaining int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_replication_slots WHERE slot_name=$1`, slot).Scan(&remaining); err != nil {
		t.Errorf("q276 slot absence readback: %v", err)
		return false
	}
	if remaining != 0 {
		t.Errorf("q276 slot %s still present after drop", slot)
		return false
	}
	return true
}

// q276SlotState reads the continuity fields for one slot (probe primitive 4).
type q276SlotState struct {
	Present      bool
	TwoPhase     bool
	Temporary    bool
	RestartLSN   string
	ConfirmedLSN string
}

func q276SlotStateRead(t *testing.T, q q276Querier, slot string) q276SlotState {
	t.Helper()
	var state q276SlotState
	var restart, confirmed *string
	err := q.QueryRow(context.Background(),
		`SELECT two_phase, temporary, restart_lsn::text, confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name=$1 AND database=current_database()`,
		slot).Scan(&state.TwoPhase, &state.Temporary, &restart, &confirmed)
	if err != nil {
		if err == pgx.ErrNoRows {
			return state
		}
		t.Fatal(err)
	}
	state.Present = true
	if restart != nil {
		state.RestartLSN = *restart
	}
	if confirmed != nil {
		state.ConfirmedLSN = *confirmed
	}
	return state
}

// q276CensusBaseline is everything recorded before the window opens.
type q276CensusBaseline struct {
	Markers   []string
	Manifest  q276Manifest
	WindowLSN string
	Slot      q276SlotState
}

// q276CensusCheck is the E-side census result with every violation class the
// published predicate covers ("zero AND every coverage/custody premise held",
// design §4(d)).
type q276CensusCheck struct {
	MarkerBaseline      []string
	MarkerFinal         []string
	OldLineageDelta     []string
	RegistryDelta       []string
	UnexplainedDelta    []string
	RemovedMarkers      []string
	ManifestDiffs       []string
	Prepared            int
	OpenTxn             int
	SessionsUnaccounted []string
	OldServingSessions  int
	Slot                q276SlotState
	RestartAdvanced     bool
	WalCommits          []string
	WalUnexplained      []string
	WalPrepares         []q276TwoPhaseEvent
	WalCommitPrepared   []q276TwoPhaseEvent
	Violations          []string
}

// q276RunCensus performs the fresh, independent, unfiltered E-side census:
// exact sorted-tuple marker delta partitioned by registry role class,
// closure-manifest re-read, outstanding-transaction census, session
// accounting, slot continuity and the WAL commit-visibility reconciliation.
// Lineage attribution comes ONLY from markers plus the registry; WAL is the
// commit-visibility completeness cross-check (design §6) — every decoded
// commit xid in the window must pair with a marker (a registry-explained
// closure/observer write or an in-scope effect) or the run is fatal.
func q276RunCensus(t *testing.T, q q276Querier, schema, runID string, baseline q276CensusBaseline, registry map[string]string, principals []string) q276CensusCheck {
	t.Helper()
	check := q276CensusCheck{MarkerBaseline: baseline.Markers, Slot: q276SlotStateRead(t, q, q276SlotName(runID))}
	finalMarkers := q276MarkerTuples(t, q, schema)
	check.MarkerFinal = finalMarkers
	baselineSet := map[string]bool{}
	for _, tuple := range baseline.Markers {
		baselineSet[tuple] = true
	}
	finalSet := map[string]bool{}
	for _, tuple := range finalMarkers {
		finalSet[tuple] = true
	}
	for _, tuple := range finalMarkers {
		if baselineSet[tuple] {
			continue
		}
		fields := strings.Split(tuple, "\x1f")
		if len(fields) != 12 {
			check.UnexplainedDelta = append(check.UnexplainedDelta, "malformed:"+tuple)
			continue
		}
		actor := fields[11]
		class, ok := registry[actor]
		if !ok {
			check.UnexplainedDelta = append(check.UnexplainedDelta, "unregistered-actor:"+tuple)
			continue
		}
		if class == q276ClassServing || class == q276ClassOldWriter {
			check.OldLineageDelta = append(check.OldLineageDelta, tuple)
			continue
		}
		check.RegistryDelta = append(check.RegistryDelta, tuple)
	}
	for _, tuple := range baseline.Markers {
		if !finalSet[tuple] {
			check.RemovedMarkers = append(check.RemovedMarkers, tuple)
		}
	}
	sort.Strings(check.OldLineageDelta)
	sort.Strings(check.RegistryDelta)
	sort.Strings(check.UnexplainedDelta)
	sort.Strings(check.RemovedMarkers)
	check.ManifestDiffs = q276ManifestDiff(baseline.Manifest, q276ManifestSnapshot(t, q, schema, principals))
	check.Prepared, check.OpenTxn = q276OutstandingCensus(t, q)
	sessions := q276SessionReportRead(t, q, registry)
	check.SessionsUnaccounted = sessions.Unaccounted
	check.OldServingSessions = sessions.ServingCount
	if len(check.OldLineageDelta) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("old-lineage marker delta nonzero (%d)", len(check.OldLineageDelta)))
	}
	if len(check.UnexplainedDelta) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("unexplained marker delta (%d)", len(check.UnexplainedDelta)))
	}
	if len(check.RemovedMarkers) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("baseline markers removed in-window (%d)", len(check.RemovedMarkers)))
	}
	if len(check.ManifestDiffs) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("closure manifest drift (%d rows)", len(check.ManifestDiffs)))
	}
	if check.Prepared != 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("prepared transactions outstanding (%d)", check.Prepared))
	}
	if check.OpenTxn != 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("open transactions outstanding (%d)", check.OpenTxn))
	}
	if len(check.SessionsUnaccounted) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("unaccounted sessions (%d)", len(check.SessionsUnaccounted)))
	}
	if !check.Slot.Present || !check.Slot.TwoPhase || check.Slot.Temporary {
		check.Violations = append(check.Violations, fmt.Sprintf("slot continuity broken (present=%t two_phase=%t temporary=%t)", check.Slot.Present, check.Slot.TwoPhase, check.Slot.Temporary))
	} else {
		restartValue, okRestart := pp10Q276ParseLSN(check.Slot.RestartLSN)
		baseValue, okBase := pp10Q276ParseLSN(baseline.Slot.RestartLSN)
		check.RestartAdvanced = okRestart && okBase && restartValue >= baseValue
		if !check.RestartAdvanced || check.Slot.RestartLSN == "" || check.Slot.ConfirmedLSN == "" {
			check.Violations = append(check.Violations, fmt.Sprintf("slot continuity fields incomplete (restart=%q confirmed=%q advanced=%t)", check.Slot.RestartLSN, check.Slot.ConfirmedLSN, check.RestartAdvanced))
		}
	}
	records, _ := q276PeekSlot(t, q, q276SlotName(runID), baseline.WindowLSN)
	commits, prepares, commitPrepared := pp10Q276DecodeStream(records)
	check.WalCommits = commits
	check.WalPrepares = prepares
	check.WalCommitPrepared = commitPrepared
	markerXIDs := map[string]bool{}
	for _, tuple := range finalMarkers {
		fields := strings.Split(tuple, "\x1f")
		if len(fields) == 12 {
			markerXIDs[fields[6]] = true
		}
	}
	// A decoded commit is explained by (i) a same-xid marker OR a
	// registry-declared closure/observer write (recorded with its exact
	// transaction xid by q276ClosureWriteWithEvent), else it is unexplained
	// and fatal (packet rule; design §4(a)/§6).
	eventRows, err := q.Query(context.Background(),
		`SELECT top_level_xid8 FROM `+q276Qualified(schema, "q276_registry_events")+` WHERE run_id=$1`, runID)
	if err != nil {
		t.Fatal(err)
	}
	eventXIDs := map[string]bool{}
	for eventRows.Next() {
		var xid string
		if err := eventRows.Scan(&xid); err != nil {
			t.Fatal(err)
		}
		eventXIDs[xid] = true
	}
	if err := eventRows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, xid := range commits {
		if !markerXIDs[xid] && !eventXIDs[xid] {
			check.WalUnexplained = append(check.WalUnexplained, xid)
		}
	}
	sort.Strings(check.WalUnexplained)
	if len(check.WalUnexplained) > 0 {
		check.Violations = append(check.Violations, fmt.Sprintf("unexplained WAL stream commits (%d): %s", len(check.WalUnexplained), strings.Join(check.WalUnexplained, ",")))
	}
	return check
}

// q276RunManifestDigest binds the baseline manifest, baseline markers and
// registry declarations into the receipt (grep-able census receipt line).
func q276RunManifestDigest(baseline q276CensusBaseline, registryClasses map[string]string) string {
	hash := sha256.New()
	for _, row := range baseline.Manifest.canonical() {
		fmt.Fprintln(hash, row)
	}
	for _, tuple := range baseline.Markers {
		fmt.Fprintln(hash, tuple)
	}
	keys := make([]string, 0, len(registryClasses))
	for principal := range registryClasses {
		keys = append(keys, principal)
	}
	sort.Strings(keys)
	for _, principal := range keys {
		fmt.Fprintln(hash, principal+"|"+registryClasses[principal])
	}
	fmt.Fprintln(hash, "window_lsn|"+baseline.WindowLSN)
	return fmt.Sprintf("%x", hash.Sum(nil))
}

// TestPP10Q276DecodeShapes pins the parser to the exact PROBE5-LOG.txt
// message shapes (binding evidence for the row's two-phase assertions).
func TestPP10Q276DecodeShapes(t *testing.T) {
	records := []q276WalRecord{
		{LSN: "0/19431C0", XID: "732", Data: "BEGIN 732\nCOMMIT 732"},
		{LSN: "0/19431D8", XID: "733", Data: "BEGIN 733\ntable public.t5: INSERT: id[integer]:1 v[text]:'pre-B'\nPREPARE TRANSACTION 'probe_gid_5', txid 733"},
		{LSN: "0/19431F8", XID: "733", Data: "COMMIT PREPARED 'probe_gid_5', txid 733"},
		{LSN: "0/1943200", XID: "734", Data: "BEGIN 734\ntable public.t5: INSERT: id[integer]:2 v[text]:'post'\nCOMMIT 734"},
	}
	commits, prepares, commitPrepared := pp10Q276DecodeStream(records)
	// Two plain commits (732 catalog-only pair, 734 ordinary); the prepared
	// transaction 733 contributes no plain COMMIT, only its PREPARE and
	// COMMIT PREPARED records.
	if len(commits) != 2 || commits[0] != "732" || commits[1] != "734" {
		t.Fatalf("commit decode mismatch: %v", commits)
	}
	if len(prepares) != 1 || prepares[0].GID != "probe_gid_5" || prepares[0].XID != "733" {
		t.Fatalf("prepare decode mismatch: %+v", prepares)
	}
	if len(commitPrepared) != 1 || commitPrepared[0].GID != "probe_gid_5" || commitPrepared[0].XID != "733" {
		t.Fatalf("commit-prepared decode mismatch: %+v", commitPrepared)
	}
	if prepares[0].XID != commitPrepared[0].XID {
		t.Fatal("two-phase xid pairing broken")
	}
}

// TestPP10Q276ParseLSN pins fail-closed LSN ordering.
func TestPP10Q276ParseLSN(t *testing.T) {
	if value, ok := pp10Q276ParseLSN("0/19431F8"); !ok || value != 0x19431F8 {
		t.Fatalf("simple lsn parse: %d %t", value, ok)
	}
	a, _ := pp10Q276ParseLSN("0/19431C0")
	b, _ := pp10Q276ParseLSN("0/19431F8")
	if a >= b {
		t.Fatal("lsn ordering broken")
	}
	c, okC := pp10Q276ParseLSN("1/0")
	if !okC || c != 1<<32 {
		t.Fatalf("high lsn parse: %d %t", c, okC)
	}
	for _, bad := range []string{"", "bogus", "0/", "/1", "0/zz"} {
		if _, ok := pp10Q276ParseLSN(bad); ok {
			t.Fatalf("malformed LSN %q parsed", bad)
		}
	}
}
