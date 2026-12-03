package records_test

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
)

func TestCheckSyntheticRuntimeAcceptsIndependentFixtureSchemas(t *testing.T) {
	first, second := testdb.New(t), testdb.New(t)
	r1, i1 := testdb.SyntheticRuntime(t, first)
	r2, i2 := testdb.SyntheticRuntime(t, second)
	ctx := context.Background()
	if err := records.CheckSyntheticRuntime(ctx, r1, i1); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r2, i2); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r1, i2); err == nil {
		t.Fatal("startup accepted identity pool from a different fixture schema")
	}
}

func TestCheckSyntheticRuntimeRejectsExtraSequence(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	role := pgx.Identifier{r.Config().ConnConfig.User}.Sanitize()
	if _, err := owner.Exec(ctx, `CREATE SEQUENCE synthetic_unrelated; GRANT USAGE ON SEQUENCE synthetic_unrelated TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil {
		t.Fatal("startup accepted unrelated sequence access on the records login")
	}
}

func TestCheckSyntheticRuntimeRejectsForeignSchema(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	schema := pgx.Identifier{owner.Config().ConnConfig.RuntimeParams["search_path"] + "_foreign"}.Sanitize()
	role := pgx.Identifier{r.Config().ConnConfig.User}.Sanitize()
	if _, err := owner.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Error(err)
		}
	})
	table := schema + ".do_not_serve"
	if _, err := owner.Exec(ctx, `CREATE TABLE `+table+` (id integer); GRANT USAGE ON SCHEMA `+schema+` TO `+role+`; GRANT SELECT ON `+table+` TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil {
		t.Fatal("startup accepted records privilege in a foreign schema")
	}
}
