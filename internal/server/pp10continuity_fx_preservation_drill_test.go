//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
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

// This row deliberately fails closed until the physical schedule and all
// three Q-16 cells can be joined. In particular, never fall back to the
// accepted Q-16 copy fixture, which serves the copy with K1.
func f8PreservationRow(t *testing.T, _ *drillRig) string {
	t.Logf("F8_CLEANUP_CONTRACT %s", f8CleanupContract)
	panic("TODO F8 Q-16-scenario.01: build physical rollback, pgB restore, old-role barriers, fresh R2/I2 and call f8ComposeTarget; complete post-drain and handoff sequence; Q-16-disclosure.01 and Q-16-ac.01 require calibrated storage and AC observers")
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
