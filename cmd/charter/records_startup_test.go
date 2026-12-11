package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RC4-a (#33 AC-05): startup refuses a missing, aliased or over-privileged
// records credential on the standard authenticated profile, and accepts four
// pairwise-distinct restricted logins.
func TestOpenServingRecordsCredentialBoundary(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()

	// A distinct budget login for the authenticated profile.
	var b [5]byte
	_, _ = rand.Read(b[:])
	sfx := hex.EncodeToString(b[:])
	budgetRole := "charter_rt_budget_" + sfx
	pw := "pw-" + sfx
	if _, err := owner.Exec(ctx, `CREATE ROLE `+budgetRole+` LOGIN PASSWORD '`+pw+`'`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `GRANT charter_budget_app TO `+budgetRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = owner.Exec(context.Background(), `DROP OWNED BY `+budgetRole)
		_, _ = owner.Exec(context.Background(), `DROP ROLE `+budgetRole)
	})
	base := os.Getenv("CHARTER_TEST_DATABASE_URL")
	u, err := url.Parse(base)
	if err != nil || base == "" {
		t.Fatalf("bad CHARTER_TEST_DATABASE_URL: %v", err)
	}
	schema := owner.Config().ConnConfig.RuntimeParams["search_path"]
	bu := *u
	bu.User = url.UserPassword(budgetRole, pw)
	q := bu.Query()
	q.Set("search_path", schema)
	bu.RawQuery = q.Encode()
	budgetURL := bu.String()
	budgetPool, err := pgxpool.New(ctx, budgetURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(budgetPool.Close)
	_ = budgetPool

	auth := config.OIDC{TenantID: guid, Audience: "api-client-id", RequiredScope: "charter.access"}
	good := config.Config{DatabaseURL: c.WorkspaceURL, EvidenceDatabaseURL: c.EvidenceURL,
		BudgetDatabaseURL: budgetURL, RecordsDatabaseURL: c.RecordsURL, OIDC: auth}
	if s, err := openServing(ctx, good); err != nil {
		if s != nil {
			s.Close()
		}
		t.Fatalf("distinct restricted logins rejected: %v", err)
	} else {
		s.Close()
	}

	for name, tc := range map[string]struct {
		mutate func(*config.Config)
		want   string
	}{
		"missing records login with auth enabled": {
			func(cfg *config.Config) { cfg.RecordsDatabaseURL = "" }, "CHARTER_RECORDS_DATABASE_URL"},
		"records login equals workspace login": {
			func(cfg *config.Config) { cfg.RecordsDatabaseURL = cfg.DatabaseURL }, "different"},
		"records login equals evidence login": {
			func(cfg *config.Config) { cfg.RecordsDatabaseURL = cfg.EvidenceDatabaseURL }, "different"},
		"records login equals budget login": {
			func(cfg *config.Config) { cfg.RecordsDatabaseURL = cfg.BudgetDatabaseURL }, "different"},
		"records login equals workspace login (different password)": {
			func(cfg *config.Config) {
				cfg.RecordsDatabaseURL = strings.Replace(cfg.DatabaseURL, ":pw-", ":other-pw-", 1)
			}, "different"},
	} {
		cfg := good
		tc.mutate(&cfg)
		s, err := openServing(ctx, cfg)
		if err == nil {
			if s != nil {
				s.Close()
			}
			t.Errorf("%s: unsafe configuration accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", name, err.Error(), tc.want)
		}
		if strings.Contains(err.Error(), pw) || strings.Contains(err.Error(), "password=") {
			t.Errorf("%s: error leaks a secret: %q", name, err.Error())
		}
	}

	// Workspace login with a records write privilege is refused.
	if _, err := owner.Exec(ctx, `GRANT INSERT ON holds TO `+c.WorkspaceRole); err != nil {
		t.Fatal(err)
	}
	if s, err := openServing(ctx, good); err == nil || !strings.Contains(err.Error(), "holds") {
		if s != nil {
			s.Close()
		}
		t.Errorf("workspace records write accepted: %v", err)
	}
	if _, err := owner.Exec(ctx, `REVOKE INSERT ON holds FROM `+c.WorkspaceRole); err != nil {
		t.Fatal(err)
	}
	// Records login with an extra privilege is refused.
	if _, err := owner.Exec(ctx, `GRANT TRUNCATE ON holds TO `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	if s, err := openServing(ctx, good); err == nil || !strings.Contains(err.Error(), "records") {
		if s != nil {
			s.Close()
		}
		t.Errorf("records extra privilege accepted: %v", err)
	}
	if _, err := owner.Exec(ctx, `REVOKE TRUNCATE ON holds FROM `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
}
