//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package records_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func seedGoverningD5(t *testing.T) (*pgxpool.Pool, string, map[string]string) {
	t.Helper()
	ctx := context.Background()
	db := testdb.New(t)
	tenant := "10000000-0000-0000-0000-000000000001"
	ids := map[string]string{
		"project":  "20000000-0000-0000-0000-000000000001",
		"matter":   "30000000-0000-0000-0000-000000000001",
		"proposer": "40000000-0000-0000-0000-000000000001",
		"subject":  "40000000-0000-0000-0000-000000000002",
		"approver": "40000000-0000-0000-0000-000000000003",
		"disabled": "40000000-0000-0000-0000-000000000004",
		"request":  "50000000-0000-0000-0000-000000000001",
		"grant":    "60000000-0000-0000-0000-000000000001",
	}
	must := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed D-5 fixture: %v", err)
		}
	}
	must(`INSERT INTO tenants(id,issuer,idp_tenant_id,name) VALUES($1,'https://d5.invalid','d5','synthetic D5')`, tenant)
	for _, id := range []string{ids["proposer"], ids["subject"], ids["approver"], ids["disabled"]} {
		must(`INSERT INTO users(id,tenant_id,display_name) VALUES($1,$2,'synthetic')`, id, tenant)
	}
	must(`INSERT INTO projects(id,tenant_id,name,matter_id) VALUES($1,$2,'synthetic',$3)`, ids["project"], tenant, ids["matter"])
	must(`INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
	 VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$5::uuid],ARRAY[]::uuid[],90)`, tenant, ids["project"], ids["matter"], ids["proposer"], ids["approver"])
	must(`INSERT INTO synthetic_membership_requests(id,tenant_id,project_id,matter_id,proposer_id,proposer_epoch,subject_id,subject_epoch,mapping_epoch,operation,purpose,lifetime_seconds,intent_digest)
	 VALUES($1,$2,$3,$4,$5,0,$6,0,0,'read','initial purpose',60,$7)`, ids["request"], tenant, ids["project"], ids["matter"], ids["proposer"], ids["subject"], bytes.Repeat([]byte{0x5a}, 32))
	must(`INSERT INTO synthetic_membership_grants(id,tenant_id,request_id,proposer_id,subject_id,approver_id,approver_epoch,approved_at,expires_at)
	 VALUES($1,$2,$3,$4,$5,$6,0,clock_timestamp(),clock_timestamp()+interval '1 hour')`, ids["grant"], tenant, ids["request"], ids["proposer"], ids["subject"], ids["approver"])
	must(`INSERT INTO tenant_roles(tenant_id,user_id,role,granted_by) VALUES($1,$2,'operator',$3)`, tenant, ids["approver"], ids["proposer"])
	return db, tenant, ids
}

func TestGoverningDigestBindsCanonicalAuthorityRows(t *testing.T) {
	cases := []struct {
		name, sql string
		args      func(map[string]string, string) []any
	}{
		{"grant-actor-epoch", `UPDATE synthetic_membership_grants SET approver_epoch=approver_epoch+1 WHERE tenant_id=$1 AND id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["grant"]} }},
		{"request-provenance", `UPDATE synthetic_membership_requests SET purpose=purpose||' changed' WHERE tenant_id=$1 AND id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["request"]} }},
		{"policy-authority", `UPDATE synthetic_membership_policies SET sponsors=ARRAY[$3::uuid] WHERE tenant_id=$1 AND project_id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["project"], i["approver"]} }},
		{"disabled-user", `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["disabled"]} }},
		{"project-scope", `UPDATE projects SET matter_id='30000000-0000-0000-0000-000000000099' WHERE tenant_id=$1 AND id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["project"]} }},
		{"tenant-role", `UPDATE tenant_roles SET role='records_officer' WHERE tenant_id=$1 AND user_id=$2`, func(i map[string]string, tenant string) []any { return []any{tenant, i["approver"]} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, tenant, ids := seedGoverningD5(t)
			ctx := context.Background()
			before, err := records.GoverningDigest(ctx, db, tenant)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, tc.sql, tc.args(ids, tenant)...); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			after, err := records.GoverningDigest(ctx, db, tenant)
			if err != nil {
				t.Fatal(err)
			}
			if before == after {
				t.Fatalf("D-5 governing digest ignored %s mutation", tc.name)
			}
		})
	}
}

func TestGoverningDigestIgnoresPendingRequestsAndCanonicalizesTime(t *testing.T) {
	db, tenant, ids := seedGoverningD5(t)
	ctx := context.Background()
	before, err := records.GoverningDigest(ctx, db, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO synthetic_membership_requests(tenant_id,project_id,matter_id,proposer_id,proposer_epoch,subject_id,subject_epoch,mapping_epoch,operation,purpose,lifetime_seconds,intent_digest)
	 VALUES($1,$2,$3,$4,0,$5,0,0,'read','pending request',30,$6)`, tenant, ids["project"], ids["matter"], ids["proposer"], ids["disabled"], bytes.Repeat([]byte{0x6b}, 32)); err != nil {
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(ctx, db, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("pending request changed governing digest before it acquired authority")
	}
	utc, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = utc.Exec(ctx, `SET LOCAL TIME ZONE 'UTC'`); err != nil {
		t.Fatal(err)
	}
	d1, err := records.GoverningDigest(ctx, utc, tenant)
	if err != nil {
		t.Fatal(err)
	}
	_ = utc.Rollback(ctx)
	local, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = local.Exec(ctx, `SET LOCAL TIME ZONE 'America/Los_Angeles'`); err != nil {
		t.Fatal(err)
	}
	d2, err := records.GoverningDigest(ctx, local, tenant)
	if err != nil {
		t.Fatal(err)
	}
	_ = local.Rollback(ctx)
	if d1 != d2 {
		t.Fatal("canonical governing serialization varied with connection timezone")
	}
}

func TestGoverningDigestACLIsMetadataOnly(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	var requestRead, policyRead, documentRead, helperExec bool
	err := db.QueryRow(ctx, `SELECT has_table_privilege('charter_synthetic_recovery','synthetic_membership_requests','SELECT'),
	 has_table_privilege('charter_synthetic_recovery','synthetic_membership_policies','SELECT'),
	 has_table_privilege('charter_synthetic_recovery','synthetic_membership_documents','SELECT'),
	 has_function_privilege('charter_synthetic_recovery','synthetic_governing_row(anyelement)','EXECUTE')`).Scan(&requestRead, &policyRead, &documentRead, &helperExec)
	if err != nil {
		t.Fatal(err)
	}
	if !requestRead || !policyRead || documentRead || !helperExec {
		t.Fatalf("recovery ACL not metadata-only: requests=%t policies=%t documents=%t helper=%t", requestRead, policyRead, documentRead, helperExec)
	}
	schema := db.Config().ConnConfig.RuntimeParams["search_path"]
	if _, err := db.Exec(ctx, `GRANT USAGE ON SCHEMA `+pgx.Identifier{schema}.Sanitize()+` TO charter_synthetic_recovery`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE charter_synthetic_recovery`); err != nil {
		t.Fatal(err)
	}
	if _, err := records.GoverningDigest(ctx, tx, "10000000-0000-0000-0000-000000000001"); err != nil {
		t.Fatalf("guarded recovery role cannot compute governing digest: %v", err)
	}
}
