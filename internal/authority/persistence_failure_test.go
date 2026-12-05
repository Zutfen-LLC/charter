// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A failed durable append must never leave readable phantom authority in the
// in-memory chain. Exact lookup is used by legitimate unknown-ACK retries.
func TestPersistenceFailureCannotExposeUnwrittenAuthority(t *testing.T) {
	dir := t.TempDir()
	_, serving, operator, _, lineage := startAC(t, dir)
	const tenant = "persistence-failure"
	bootstrapHandoff(t, operator, tenant, lineage.Digest(), 1)
	ctx := context.Background()
	transition := TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "grant", ActorID: "operator", IntentID: "durability-intent"}
	if _, _, err := serving.Append(ctx, &AppendRequest{Kind: KindIntent, TenantID: tenant, ExpectedSlot: 4, ExpectedAuthorityHead: 1, Payload: mustJSON(t, IntentPayload{IntentID: transition.IntentID, Transition: transition})}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tenants", tenant+".jsonl")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := path + ".before-failure"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	_, _, err = serving.Append(ctx, &AppendRequest{Kind: KindRevoke, TenantID: tenant, Position: 2, GoverningDigest: Digest{2}, ExpectedSlot: 5, ExpectedAuthorityHead: 1, Payload: mustJSON(t, transition)})
	var api *APIError
	if !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatal("fixture did not exercise actual persistence failure")
	}
	if _, err := serving.Head(ctx, tenant); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatal("failed durable append exposed phantom authority through Head")
	}
	if _, err := serving.Chain(ctx, tenant, 0); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatal("failed durable append exposed phantom authority through exact chain lookup")
	}
	if _, _, err := operator.Append(ctx, &AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 6, ExpectedAuthorityHead: 2, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "after-io-failure", Generation: 1, PriorLineage: lineage.Digest()})}); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatal("poisoned persistence accepted further appends")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	retained, err := os.ReadFile(path)
	if err != nil || string(retained) != string(original) {
		t.Fatal("failed append altered retained durable prefix")
	}
	restarted, err := NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.tenants[tenant]; got.authorityHead != 1 || len(got.intents) != 1 || len(got.records) != 4 {
		t.Fatal("restarted authority did not recover exact original durable prefix")
	}
}
