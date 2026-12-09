//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// drillCatalogFingerprint reads one image's schema catalog fingerprint —
// object identities, ownership and ACLs — as a comparable string. It does
// not establish data equivalence.
func drillCatalogFingerprint(t *testing.T, pool *pgxpool.Pool, schema string) string {
	t.Helper()
	const query = `SELECT COALESCE(jsonb_agg(row_to_json(x) ORDER BY x.kind,x.name), '[]'::jsonb)::text FROM (
SELECT 'schema' AS kind, n.nspname AS name, pg_get_userbyid(n.nspowner) AS owner, COALESCE(n.nspacl,acldefault('n',n.nspowner))::text AS acl FROM pg_namespace n WHERE n.nspname=$1
UNION ALL
SELECT 'relation', c.relname || ':' || c.relkind::text, pg_get_userbyid(c.relowner), COALESCE(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,c.relowner))::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','S','f')
UNION ALL
SELECT 'routine', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', pg_get_userbyid(p.proowner), COALESCE(p.proacl,acldefault('f',p.proowner))::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1
) x`
	var a string
	if err := pool.QueryRow(t.Context(), query, schema).Scan(&a); err != nil {
		t.Fatalf("schema catalog: %v", err)
	}
	if a == "[]" {
		t.Fatal("schema catalog fingerprint is empty")
	}
	return a
}

// drillRequireCopyCatalog compares object identities, ownership and ACLs on the
// two live PostgreSQL instances. It does not establish data equivalence.
func drillRequireCopyCatalog(t *testing.T, source, target *pgxpool.Pool, schema string) {
	t.Helper()
	a := drillCatalogFingerprint(t, source, schema)
	b := drillCatalogFingerprint(t, target, schema)
	if a != b {
		var aa, bb []map[string]any
		if json.Unmarshal([]byte(a), &aa) == nil && json.Unmarshal([]byte(b), &bb) == nil {
			for i := 0; i < len(aa) && i < len(bb); i++ {
				if fmt.Sprint(aa[i]) != fmt.Sprint(bb[i]) {
					t.Logf("catalog mismatch source=%v copy=%v", aa[i], bb[i])
				}
			}
		}
		t.Fatalf("schema object identity/owner/ACL mismatch or empty (source bytes=%d, copy bytes=%d)", len(a), len(b))
	}
}
