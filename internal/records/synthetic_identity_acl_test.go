package records_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
)

func TestCheckSyntheticRuntimeRejectsIdentityExtraSequence(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("isolated baseline: %v", err)
	}
	role := pgx.Identifier{i.Config().ConnConfig.User}.Sanitize()
	if _, err := owner.Exec(ctx, `CREATE SEQUENCE synthetic_identity_unrelated;
		GRANT USAGE ON SEQUENCE synthetic_identity_unrelated TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil || !strings.Contains(err.Error(), "sequence") {
		t.Fatalf("unexpected identity sequence privilege had no sequence refusal: %v", err)
	}
	if _, err := owner.Exec(ctx, `REVOKE USAGE ON SEQUENCE synthetic_identity_unrelated FROM `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("unused sequence without privilege must be harmless: %v", err)
	}
}

func TestCheckSyntheticRuntimeRejectsIdentityForeignSchema(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("isolated baseline: %v", err)
	}
	schema := pgx.Identifier{owner.Config().ConnConfig.RuntimeParams["search_path"] + "_idforeign"}.Sanitize()
	role := pgx.Identifier{i.Config().ConnConfig.User}.Sanitize()
	if _, err := owner.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Error(err)
		}
	})
	table := schema + ".unrelated"
	if _, err := owner.Exec(ctx, `CREATE TABLE `+table+` (id integer); GRANT SELECT ON `+table+` TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("table ACL in an unusable schema must not permit access: %v", err)
	}
	if _, err := owner.Exec(ctx, `GRANT USAGE ON SCHEMA `+schema+` TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil || !strings.Contains(err.Error(), "outside its admitted relations") {
		t.Fatalf("unexpected identity namespace privilege had no foreign-scope refusal: %v", err)
	}
}
