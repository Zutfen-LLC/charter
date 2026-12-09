//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// F8 cleanup is local to the test-owned SQL objects. The controller owns and
// verifies Docker resources; this value does not assert that teardown ran.
const f8CleanupContract = `{"version":1,"test_owned":["witness_triggers","witness_function","witness_sequence"],"controller_owned":["containers","network","volumes"],"partial_setup":"per_resource_t_cleanup"}`

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-PRESERVATION", f8PreservationRow})
}

// The row must fail closed until all three cells are implemented. In
// particular, never attach the accepted Q-16 K1 copy as a serving stack.
func f8PreservationRow(t *testing.T, r *drillRig) string {
	t.Logf("F8_CLEANUP_CONTRACT %s", f8CleanupContract)
	source := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, source)
	pp10SeedPreservationWitness(t, source)
	baseline := pp10PreservationSnapshot(t, source)
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	pp10RequireGateState(t, source, records.GateOpenCurrent)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, source, source.http.e.st.DB)
	position, ack := drillMarkers(t, source)
	head, chain := f8Chain(t, source)
	if position != ack || ack != head.AuthorityHead {
		t.Fatal("F8 checkpoint is not at the authenticated authority head")
	}
	if pp10PreservationSnapshot(t, source) != baseline {
		t.Fatal("F8 healthy controls changed preservation baseline")
	}
	f8ResetSourcePools(source)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	f8ResetSourcePools(source)
	source.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(surfaces[1]), "", http.StatusNoContent)
	advanced, advancedChain := f8Chain(t, source)
	if advanced.AuthorityHead != head.AuthorityHead+1 {
		t.Fatal("F8 revoke did not advance exactly one position")
	}
	// Requests above have completed. No handler or background worker is
	// running while the controller stops and restores the source cluster.
	f8ResetSourcePools(source)
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	f8ResetSourcePools(source)
	db, system := q11DatabaseIdentity(t, source, source.http.e.st.DB)
	p, a := drillMarkers(t, source)
	restoredHead, restoredChain := f8Chain(t, source)
	if db != sourceDB || system != sourceSystem || p != position || a != ack || !reflect.DeepEqual(restoredHead, advanced) || !reflect.DeepEqual(restoredChain, advancedChain) || len(restoredChain) <= len(chain) || !reflect.DeepEqual(restoredChain[:len(chain)], chain) || pp10PreservationSnapshot(t, source) != baseline {
		t.Fatal("F8 source rollback identity, checkpoint, AC, or preservation mismatch")
	}
	pp10RequireGateState(t, source, records.GateClosedConflict)

	// The driver dumps the stale source and restores pgB before either new
	// witness exists. Only a copy-owner observer is built here, never K1.
	drillDump(t, r, source)
	owner := attachOwnerPool(t, r.copyURL, source.http.records)
	copyHTTP := *source.http
	copyEnv, copyStore := *source.http.e, *source.http.e.st
	copyStore.DB = owner
	copyEnv.st = &copyStore
	copyHTTP.e = &copyEnv
	copyHTTP.records, copyHTTP.identity, copyHTTP.h, copyHTTP.foreign = nil, nil, nil, nil
	copyFx := &pp10ContinuityFixture{http: &copyHTTP, audit: owner, operator: source.operator}
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, owner)
	if copySystem == sourceSystem || copyDB == "" || pp10PreservationSnapshot(t, copyFx) != baseline {
		t.Fatal("F8 restored copy identity or preservation baseline mismatch")
	}
	for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
		var witnesses int
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relname='pp10_preservation_write_witness'`).Scan(&witnesses); err != nil || witnesses != 0 {
			t.Fatalf("F8 archive contains witness before installation: %d %v", witnesses, err)
		}
	}
	sourceWitness := f8InstallWitness(t, source)
	copyWitness := f8InstallWitness(t, copyFx)
	check := func(phase string) {
		t.Helper()
		sourceWitness.check(t, "source "+phase)
		copyWitness.check(t, "copy "+phase)
		ref := source.http.fixture.ref
		storage := source.http.service.Storage
		hold, err := storage.LegalHold(source.http.ctx, ref.Key, ref.Version)
		if err != nil || hold != "ON" {
			t.Fatalf("F8 %s: fixture hold %q: %v", phase, hold, err)
		}
		if err := storage.Head(source.http.ctx, ref.Key, ref.Version); err != nil {
			t.Fatalf("F8 %s: fixture version absent: %v", phase, err)
		}
	}
	check("installed witnesses")
	for _, s := range surfaces {
		check("before stale " + s.ID)
		drillRequireClosedRelease(t, source, s)
		check("after stale " + s.ID)
	}

	// The guarded recovery writer is not a serving identity and does not
	// carry K1 into pgB. Its operator is the separately authenticated client.
	copyFx.guarded = attachPool(t, r.copyURL, source.guarded)
	svc := replayRecovery(t, copyFx)
	check("before admission")
	id, generation, err := svc.Admission(copyHTTP.ctx, copyEnv.tenant)
	if err != nil {
		t.Fatal(err)
	}
	check("after admission")
	active, _ := f8Chain(t, source)
	if !active.RecoveryActive || active.ControlSlot.Kind != "recovery" || active.ControlSlot.ID != id || active.ControlSlot.Generation != generation {
		t.Fatal("F8 admission did not establish the exact recovery owner")
	}
	pp10RequireGateState(t, source, records.GateRecoveryPending)
	for _, s := range surfaces {
		check("before admitted " + s.ID)
		drillRequireClosedRelease(t, source, s)
		check("after admitted " + s.ID)
	}
	check("before source barrier")
	sourceBarrier := pp10PositiveBarrier(t, source, id, generation)
	check("after source barrier")
	seenRoles := map[string]bool{}
	copyBarriers := []f8CopyBarrier{}
	for _, pool := range []*pgxpool.Pool{source.http.records, source.http.identity} {
		role := pool.Config().ConnConfig.User
		if !seenRoles[role] {
			seenRoles[role] = true
			copyBarriers = append(copyBarriers, f8ExcludeCopiedRole(t, r, copyFx, pool, id, generation, source.lineage.Digest()))
			check("after copy barrier " + role)
		}
	}
	t.Logf("F8_RECOVERY_BARRIERS %s", mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarriers}))
	// Custody is separate from either database and the controller stores. The
	// successor is not yet attached to any client or serving stack.
	keyPath, next := q07Custody(t, r, source.lineage)
	if keyPath == "" || next.Digest() == source.lineage.Digest() {
		t.Fatal("F8 successor custody or lineage separation failed")
	}
	panic("TODO Q-16-scenario.01: F8 design v4:25 fresh post-restore R2/I2 isolation; searched q07RestoredStack:435-479 and testdb/synthetic_runtime.go:15-99 (no post-barrier target-only precedent)")
	panic("TODO Q-16-disclosure.01: calibrated per-instance storage observations not implemented")
	panic("TODO Q-16-ac.01: calibrated per-request AC append observations not implemented")
}

// f8CopyBarrier records the independently observed exclusion on pgB. An
// absent role is distinct from a proven 28000 rejection of an existing role.
type f8CopyBarrier struct {
	ControlID         string               `json:"control_id"`
	Generation        uint64               `json:"generation"`
	Lineage           authority.Digest     `json:"lineage"`
	Database          string               `json:"database"`
	SystemID          string               `json:"system_identifier"`
	Schema            string               `json:"schema"`
	Role              string               `json:"role"`
	Absent            bool                 `json:"absent"`
	Backends          []pp10DrainedBackend `json:"backends"`
	Remaining         int                  `json:"remaining_backends"`
	Prepared          int                  `json:"prepared_remaining"`
	ReconnectSQLState string               `json:"reconnect_sqlstate"`
}

func f8ExcludeCopiedRole(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, old *pgxpool.Pool, id string, generation uint64, digest authority.Digest) f8CopyBarrier {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
	defer cancel()
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("F8 copy barrier lacks exact active recovery owner")
	}
	owner := fx.http.e.st.DB
	receipt := f8CopyBarrier{ControlID: id, Generation: generation, Lineage: digest, Role: old.Config().ConnConfig.User, Backends: []pp10DrainedBackend{}}
	if err := owner.QueryRow(ctx, `SELECT current_database(), system_identifier::text, current_schema() FROM pg_control_system()`).Scan(&receipt.Database, &receipt.SystemID, &receipt.Schema); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, receipt.Role).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		receipt.Absent = true
		return receipt
	}
	rows, err := owner.Query(ctx, `SELECT pid,backend_start,coalesce(state,'unknown') FROM pg_stat_activity WHERE usename=$1 ORDER BY pid`, receipt.Role)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b pp10DrainedBackend
		if err := rows.Scan(&b.PID, &b.Started, &b.State); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		receipt.Backends = append(receipt.Backends, b)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if _, err := owner.Exec(ctx, "ALTER ROLE "+pgx.Identifier{receipt.Role}.Sanitize()+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	for i, b := range receipt.Backends {
		var terminated bool
		err := owner.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND usename=$3`, b.PID, b.Started, receipt.Role).Scan(&terminated)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if !terminated {
			var still bool
			if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, b.PID, b.Started).Scan(&still); err != nil || still {
				t.Fatal("F8 old copy session termination unproven")
			}
		}
		receipt.Backends[i].Outcome = "session terminated or independently absent"
	}
	var noLogin bool
	if err := owner.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, receipt.Role).Scan(&noLogin); err != nil || !noLogin {
		t.Fatal("F8 copy NOLOGIN missing")
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename=$1`, receipt.Role).Scan(&receipt.Remaining); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&receipt.Prepared); err != nil {
		t.Fatal(err)
	}
	if receipt.Remaining != 0 || receipt.Prepared != 0 {
		t.Fatal("F8 copy barrier has remaining sessions or prepared transactions")
	}
	cfg, err := pgx.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.User, cfg.Password = receipt.Role, old.Config().ConnConfig.Password
	cfg.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "28000" {
		t.Fatalf("F8 old copy login reconnect was not refused 28000: %v", err)
	}
	receipt.ReconnectSQLState = pgErr.Code
	return receipt
}

// Stop/start invalidates all idle sockets. Deduplicate aliases (the observer
// and audit pools may be the same) before accepting any subsequent DB use.
func f8ResetSourcePools(fx *pp10ContinuityFixture) {
	seen := map[*pgxpool.Pool]bool{}
	for _, pool := range []*pgxpool.Pool{fx.http.records, fx.http.identity, fx.http.e.st.DB, fx.guarded, fx.audit} {
		if pool != nil && !seen[pool] {
			seen[pool] = true
			pool.Reset()
		}
	}
}

func f8Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil || uint64(len(chain)) != head.SlotHead {
		t.Fatalf("F8 incomplete or invalid signed chain: %v", err)
	}
	for i, rec := range chain {
		if rec.Slot != uint64(i+1) || rec.TenantID != fx.http.e.tenant {
			t.Fatal("F8 chain slot or tenant mismatch")
		}
	}
	return head, chain
}

func f8CleanupSQL(t *testing.T, owner *pgxpool.Pool, label, statement string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := owner.Exec(ctx, statement); err != nil {
			t.Errorf("F8 cleanup %s: %v", label, err)
		}
	})
}

// f8Witness is confined to one restored image and its separately authenticated
// owner pool. Statement triggers cannot observe SQL rejected before firing.
type f8Witness struct {
	fx                       *pp10ContinuityFixture
	owner                    *pgxpool.Pool
	schema, ownerName        string
	functionOID, sequenceOID uint32
	baseline                 string
}

var f8Families = []struct{ name, table, mutation string }{
	{"holds", "holds", `UPDATE holds SET reason=reason || ' f8-control' WHERE tenant_id=$1`},
	{"epochs", "matter_hold_epochs", `UPDATE matter_hold_epochs SET epoch=epoch+1 WHERE tenant_id=$1`},
	{"fence", "tenant_protection", `UPDATE tenant_protection SET protection_epoch=protection_epoch+1 WHERE tenant_id=$1`},
	{"claims", "hold_version_claims", `UPDATE hold_version_claims SET state=CASE WHEN state='pending' THEN 'protected' ELSE 'pending' END WHERE tenant_id=$1`},
	{"items", "retention_items", `UPDATE retention_items SET retention_expires_at=retention_expires_at+interval '1 second' WHERE tenant_id=$1`},
	{"duties", "synthetic_preserve_duties", `UPDATE synthetic_preserve_duties SET active=NOT active WHERE tenant_id=$1`},
	{"custodians", "hold_custodians", `DELETE FROM hold_custodians WHERE tenant_id=$1`},
	{"policies", "retention_policies", `UPDATE retention_policies SET retention_seconds=retention_seconds+1 WHERE tenant_id=$1`},
}

func f8Literal(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func f8InstallWitness(t *testing.T, fx *pp10ContinuityFixture) *f8Witness {
	t.Helper()
	ctx := fx.http.ctx
	w := &f8Witness{fx: fx, owner: fx.http.e.st.DB, baseline: pp10PreservationSnapshot(t, fx)}
	var db, system string
	if err := w.owner.QueryRow(ctx, `SELECT current_database(), current_schema(), current_user, system_identifier::text FROM pg_control_system()`).Scan(&db, &w.schema, &w.ownerName, &system); err != nil {
		t.Fatal(err)
	}
	if db == "" || system == "" || w.schema == "" || w.ownerName == "" {
		t.Fatal("incomplete witness image identity")
	}
	t.Logf("F8 witness owner database=%s system=%s schema=%s owner=%s", db, system, w.schema, w.ownerName)
	var rows [][]json.RawMessage
	if err := json.Unmarshal([]byte(w.baseline), &rows); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		if len(row) != 2 {
			t.Fatal("malformed preservation projection")
		}
		var name string
		if err := json.Unmarshal(row[0], &name); err != nil {
			t.Fatal(err)
		}
		found[name] = true
	}
	if len(found) != len(f8Families) {
		t.Fatalf("unexpected family census: %v", found)
	}
	for _, family := range f8Families {
		if !found[family.name] {
			t.Fatalf("empty preservation family %s", family.name)
		}
	}
	schema := pgx.Identifier{w.schema}.Sanitize()
	seq := pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()
	fn := pgx.Identifier{w.schema, "pp10_preservation_write_witness_fn"}.Sanitize()
	tx, err := w.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	stmts := []string{
		"CREATE SEQUENCE " + seq,
		"REVOKE ALL PRIVILEGES ON SEQUENCE " + seq + " FROM PUBLIC",
		"CREATE FUNCTION " + fn + "() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, " + schema + ", pg_temp AS $f8$ BEGIN PERFORM pg_catalog.nextval(" + f8Literal(seq) + "::pg_catalog.regclass); RETURN NULL; END; $f8$",
		"REVOKE ALL PRIVILEGES ON FUNCTION " + fn + "() FROM PUBLIC",
	}
	for _, family := range f8Families {
		stmts = append(stmts, "CREATE TRIGGER pp10_preservation_write_witness BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON "+pgx.Identifier{w.schema, family.table}.Sanitize()+" FOR EACH STATEMENT EXECUTE FUNCTION "+fn+"()")
	}
	for i, statement := range stmts {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatalf("create F8 witness: %v", err)
		}
		// Register immediately, not just after COMMIT: if commit outcome is
		// uncertain, cleanup still removes the objects this transaction made.
		// The deferred rollback runs before testing invokes these callbacks.
		switch {
		case i == 0:
			f8CleanupSQL(t, w.owner, "sequence", "DROP SEQUENCE IF EXISTS "+seq)
		case i == 2:
			f8CleanupSQL(t, w.owner, "function", "DROP FUNCTION IF EXISTS "+fn+"()")
		case i >= 4:
			table := pgx.Identifier{w.schema, f8Families[i-4].table}.Sanitize()
			f8CleanupSQL(t, w.owner, "trigger "+table, "DROP TRIGGER IF EXISTS pp10_preservation_write_witness ON "+table)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	w.verifyCatalog(t)
	for _, family := range f8Families {
		w.reset(t)
		tx, err := w.owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q := "SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x))::text,'[]') FROM " + pgx.Identifier{w.schema, family.table}.Sanitize() + " x WHERE tenant_id=$1"
		var before, after string
		if err := tx.QueryRow(ctx, q, fx.http.e.tenant).Scan(&before); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, family.mutation, fx.http.e.tenant)
		if err != nil || tag.RowsAffected() == 0 {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s calibration mutation: %v", family.name, err)
		}
		if err := tx.QueryRow(ctx, q, fx.http.e.tenant).Scan(&after); err != nil || before == "[]" || before == after {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s calibration projection: %v", family.name, err)
		}
		if !w.called(t) {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s witness did not fire", family.name)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if !w.called(t) || pp10PreservationSnapshot(t, fx) != w.baseline {
			t.Fatalf("%s rollback sensitivity/baseline failed", family.name)
		}
	}
	w.reset(t)
	return w
}

func (w *f8Witness) reset(t *testing.T) {
	t.Helper()
	if _, err := w.owner.Exec(w.fx.http.ctx, "ALTER SEQUENCE "+pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()+" RESTART WITH 1"); err != nil {
		t.Fatal(err)
	}
	if w.called(t) {
		t.Fatal("witness sequence reset failed")
	}
}

func (w *f8Witness) called(t *testing.T) bool {
	t.Helper()
	var called bool
	if err := w.owner.QueryRow(w.fx.http.ctx, "SELECT is_called FROM "+pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()).Scan(&called); err != nil {
		t.Fatal(err)
	}
	return called
}

func (w *f8Witness) verifyCatalog(t *testing.T) {
	t.Helper()
	ctx := w.fx.http.ctx
	var def, config, functionOwner, sequenceOwner string
	var secdef, functionExecute, seqSelect, seqUsage, seqUpdate, unexpected bool
	err := w.owner.QueryRow(ctx, `SELECT p.oid,c.oid,pg_get_functiondef(p.oid),p.proconfig::text,pg_get_userbyid(p.proowner),pg_get_userbyid(c.relowner),p.prosecdef,has_function_privilege(current_user,p.oid,'EXECUTE'),has_sequence_privilege(current_user,c.oid,'SELECT'),has_sequence_privilege(current_user,c.oid,'USAGE'),has_sequence_privilege(current_user,c.oid,'UPDATE'), EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner) OR EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('S',c.relowner))) a WHERE a.grantee<>c.relowner) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_class c ON c.relnamespace=n.oid AND c.relname='pp10_preservation_write_witness' AND c.relkind='S' WHERE n.nspname=$1 AND p.proname='pp10_preservation_write_witness_fn' AND p.pronargs=0`, w.schema).Scan(&w.functionOID, &w.sequenceOID, &def, &config, &functionOwner, &sequenceOwner, &secdef, &functionExecute, &seqSelect, &seqUsage, &seqUpdate, &unexpected)
	if err != nil || !secdef || !functionExecute || !seqSelect || !seqUsage || !seqUpdate || unexpected || functionOwner != w.ownerName || sequenceOwner != w.ownerName || !strings.Contains(def, "pg_catalog.nextval") || !strings.Contains(config, "pg_catalog") || !strings.Contains(config, "pg_temp") || !strings.Contains(config, w.schema) {
		t.Fatalf("F8 witness function/sequence catalog invalid: %v", err)
	}
	var body string
	var boundOID uint32
	if err := w.owner.QueryRow(ctx, `SELECT prosrc, to_regclass($2)::oid FROM pg_proc WHERE oid=$1`, w.functionOID, pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()).Scan(&body, &boundOID); err != nil || boundOID != w.sequenceOID || body != " BEGIN PERFORM pg_catalog.nextval("+f8Literal(pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize())+"::pg_catalog.regclass); RETURN NULL; END; " {
		t.Fatalf("F8 witness body or sequence OID binding invalid: %v", err)
	}
	for _, family := range f8Families {
		var count int
		var definition string
		err := w.owner.QueryRow(ctx, `SELECT count(*),coalesce(max(pg_get_triggerdef(t.oid)),'') FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND t.tgname='pp10_preservation_write_witness' AND NOT t.tgisinternal AND t.tgfoid=$3 AND t.tgtype=62 AND t.tgenabled IN ('O','A')`, w.schema, family.table, w.functionOID).Scan(&count, &definition)
		if err != nil || count != 1 {
			t.Fatalf("%s trigger attachment invalid: %v", family.name, err)
		}
		t.Logf("F8 trigger %s: %s", family.name, definition)
	}
}

// checkServingACL inspects each effective privilege separately; aggregate
// PostgreSQL privilege strings do not prove that every privilege is absent.
func (w *f8Witness) checkServingACL(t *testing.T, role string) {
	t.Helper()
	ctx := w.fx.http.ctx
	var schemaUsage, schemaCreate, fnExecute, seqUsage, seqSelect, seqUpdate, ownerMember bool
	err := w.owner.QueryRow(ctx, `SELECT has_schema_privilege($1,$2,'USAGE'),has_schema_privilege($1,$2,'CREATE'),has_function_privilege($1,$3,'EXECUTE'),has_sequence_privilege($1,$4,'USAGE'),has_sequence_privilege($1,$4,'SELECT'),has_sequence_privilege($1,$4,'UPDATE'),pg_has_role($1,$5,'MEMBER')`, role, w.schema, w.functionOID, w.sequenceOID, w.ownerName).Scan(&schemaUsage, &schemaCreate, &fnExecute, &seqUsage, &seqSelect, &seqUpdate, &ownerMember)
	if err != nil || !schemaUsage || schemaCreate || fnExecute || seqUsage || seqSelect || seqUpdate || ownerMember {
		t.Fatalf("F8 serving role %s witness ACL: %v", role, err)
	}
}

// f8ComposeTarget is the composition boundary, to be called only after the
// physical old-role barriers and fresh pgB credentials have been verified.
// Neither identity is created here; in particular this helper must not be
// used to construct a K1 copy on pgB.
func f8ComposeTarget(t *testing.T, w *f8Witness, target *pp10ContinuityFixture, gate *records.AuthorityGate) {
	t.Helper()
	if target != w.fx || target.http.e.st.DB != w.owner || target.http.service.Store.DB != target.http.records || gate == nil {
		t.Fatal("F8 composition fixture, observer, service or gate mismatch")
	}
	w.verifyCatalog(t)
	for _, pool := range []*pgxpool.Pool{target.http.records, target.http.identity} {
		var role, session, db, system, schema string
		var superuser, owner, schemaOwner bool
		err := pool.QueryRow(target.http.ctx, `SELECT current_user,session_user,current_database(),system_identifier::text,current_schema(),r.rolsuper, d.datdba=r.oid, n.nspowner=r.oid FROM pg_control_system(),pg_roles r,pg_database d,pg_namespace n WHERE r.rolname=current_user AND d.datname=current_database() AND n.nspname=current_schema()`).Scan(&role, &session, &db, &system, &schema, &superuser, &owner, &schemaOwner)
		if err != nil || role != pool.Config().ConnConfig.User || role != session || superuser || owner || schemaOwner || schema != w.schema {
			t.Fatalf("F8 serving identity/configuration: %v", err)
		}
		var observerDB, observerSystem string
		if err := w.owner.QueryRow(target.http.ctx, `SELECT current_database(),system_identifier::text FROM pg_control_system()`).Scan(&observerDB, &observerSystem); err != nil || db != observerDB || system != observerSystem {
			t.Fatalf("F8 target pool image mismatch: %v", err)
		}
		w.checkServingACL(t, role)
	}
	// This is the production-equivalent composition, not an ACL surrogate.
	handler, readStore := drillGatedStack(t, target.http.ctx, target.http, gate)
	if handler == nil || readStore == nil {
		t.Fatal("F8 real target composition returned nil")
	}
	target.http.h, target.http.foreign, target.readStore = handler, handler, readStore
	w.calibrateR2(t, target.http.records)
}

// calibrateR2 uses the actual authenticated records pool after the real
// production composition succeeded; it never uses SET ROLE.
func (w *f8Witness) calibrateR2(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := w.fx.http.ctx
	var role, session, id string
	var allowed, temp bool
	if err := pool.QueryRow(ctx, `SELECT current_user,session_user,has_column_privilege(current_user,$1,'state','UPDATE'),has_database_privilege(current_user,current_database(),'TEMP')`, pgx.Identifier{w.schema, "holds"}.Sanitize()).Scan(&role, &session, &allowed, &temp); err != nil || role != pool.Config().ConnConfig.User || session != role || !allowed {
		t.Fatalf("F8 R2 identity or holds.state UPDATE privilege: %v", err)
	}
	w.checkServingACL(t, role)
	ref := w.fx.http.fixture.ref
	storage := w.fx.http.service.Storage
	checkObject := func() {
		t.Helper()
		hold, err := storage.LegalHold(ctx, ref.Key, ref.Version)
		if err != nil || hold != "ON" {
			t.Fatalf("F8 fixture hold not ON: %s %v", hold, err)
		}
		if err := storage.Head(ctx, ref.Key, ref.Version); err != nil {
			t.Fatalf("F8 fixture exact version not present: %v", err)
		}
	}
	checkObject()
	if err := w.owner.QueryRow(ctx, `SELECT id::text FROM holds WHERE tenant_id=$1 ORDER BY id LIMIT 1`, w.fx.http.e.tenant).Scan(&id); err != nil {
		t.Fatal(err)
	}
	w.reset(t)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if temp {
		if _, err := tx.Exec(ctx, `CREATE TEMP SEQUENCE pp10_preservation_write_witness`); err != nil {
			t.Fatalf("F8 temporary shadow sequence: %v", err)
		}
	} else {
		t.Log("F8 R2 has no TEMP privilege; shadow control unavailable")
	}
	tag, err := tx.Exec(ctx, "UPDATE "+pgx.Identifier{w.schema, "holds"}.Sanitize()+" SET state=state WHERE tenant_id=$1 AND id=$2", w.fx.http.e.tenant, id)
	if err != nil || tag.RowsAffected() != 1 || !w.called(t) {
		t.Fatalf("F8 non-owner statement did not reach witness: %v", err)
	}
	if temp {
		var called bool
		if err := tx.QueryRow(ctx, `SELECT is_called FROM pg_temp.pp10_preservation_write_witness`).Scan(&called); err != nil || called {
			t.Fatalf("F8 temporary shadow sequence was called: %v", err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.called(t) || pp10PreservationSnapshot(t, w.fx) != w.baseline {
		t.Fatal("F8 non-owner sensitivity lost signal or changed rows after rollback")
	}
	checkObject()
	w.reset(t)
}

func (w *f8Witness) check(t *testing.T, phase string) {
	t.Helper()
	if w.called(t) || pp10PreservationSnapshot(t, w.fx) != w.baseline {
		t.Fatalf("%s: preservation witness changed", phase)
	}
}
