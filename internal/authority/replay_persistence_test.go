// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Q-31's actual append/fsync failures complement the PostgreSQL receipt and
// unknown-ACK producer drills. The AC owns real files; no PG state is invented.
func TestReplayPersistenceFailuresKeepExclusiveRecoveryClosed(t *testing.T) {
	for _, kind := range []Kind{KindReplayPrepare, KindReplayProgress} {
		for _, boundary := range []string{"open_failure", "fsync_failure"} {
			t.Run(string(kind)+"/"+boundary, func(t *testing.T) {
				dir := t.TempDir()
				srv, _, operator, _, lineage := startAC(t, dir)
				const tenant = "replay-durability"
				ctx := context.Background()
				bootstrapHandoff(t, operator, tenant, lineage.Digest(), 1)
				bind := &AdmissionBinding{Kind: "recovery", ID: "recovery", Generation: 1}
				appendControl := func(kind Kind, slot uint64, payload any) *Record {
					t.Helper()
					record, _, err := operator.Append(ctx, &AppendRequest{Kind: kind, TenantID: tenant, ExpectedSlot: slot, ExpectedAuthorityHead: 1, Admission: bind, Payload: mustJSON(t, payload)})
					if err != nil {
						t.Fatal(err)
					}
					return record
				}
				admission := RecoveryAdmissionPayload{RecoveryID: "recovery", Generation: 1, PriorLineage: lineage.Digest()}
				appendPendingFixture(t, operator, &AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 6, ExpectedAuthorityHead: 1, Admission: bind, Payload: mustJSON(t, admission)})
				appendControl(KindRecoveryAdmission, 6, admission)
				appendControl(KindRecoveryFence, 7, RecoveryFencePayload{RecoveryID: "recovery", Generation: 1, FenceID: "fence", ImagePosition: 1, ImageDigest: Digest{1}, BaselineDigest: Digest{1}, GapFrom: 2, GapTo: 1})
				prepare := ReplayPreparePayload{RecoveryID: "recovery", Generation: 1, FenceID: "fence", StepID: "step", Operation: "narrowing", BeforeDigest: Digest{1}, AfterDigest: Digest{2}}
				var payload any = prepare
				slot := uint64(8)
				if kind == KindReplayProgress {
					prepared := appendControl(KindReplayPrepare, 8, prepare)
					payload = ReplayProgressPayload{RecoveryID: "recovery", Generation: 1, FenceID: "fence", StepID: "step", PrepareDigest: prepared.Digest, ReceiptDigest: Digest{3}, AfterDigest: Digest{2}}
					slot = 9
				}
				path := filepath.Join(dir, "tenants", tenant+".jsonl")
				prefix, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				backup := path + ".before-failure"
				if err := os.Rename(path, backup); err != nil {
					t.Fatal(err)
				}
				if boundary == "open_failure" {
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Symlink("/dev/null", path); err != nil {
						t.Fatal(err)
					}
				}
				_, _, err = operator.Append(ctx, &AppendRequest{Kind: kind, TenantID: tenant, ExpectedSlot: slot, ExpectedAuthorityHead: 1, Admission: bind, Payload: mustJSON(t, payload)})
				var api *APIError
				if !errors.As(err, &api) || api.Code != "unavailable" {
					t.Fatal("replay producer did not reach actual persistence failure")
				}
				if _, err := operator.Head(ctx, tenant); !errors.As(err, &api) || api.Code != "unavailable" {
					t.Fatal("unpersisted replay advertised a recovery stage/cursor")
				}
				if _, err := operator.Chain(ctx, tenant, 0); !errors.As(err, &api) || api.Code != "unavailable" {
					t.Fatal("unpersisted replay exposed an authenticated prepare/progress")
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(backup, path); err != nil {
					t.Fatal(err)
				}
				if _, _, err := operator.Append(ctx, &AppendRequest{Kind: kind, TenantID: tenant, ExpectedSlot: slot + 1, ExpectedAuthorityHead: 1, Admission: bind, Payload: mustJSON(t, payload)}); !errors.As(err, &api) || api.Code != "unavailable" {
					t.Fatal("restored writable storage bypassed verified restart")
				}
				bytes, err := os.ReadFile(path)
				if err != nil || string(bytes) != string(prefix) {
					t.Fatal("failed replay append changed durable history")
				}
				if err := srv.Close(); err != nil {
					t.Fatal(err)
				}
				restarted, err := NewServer(dir)
				if err != nil {
					t.Fatal(err)
				}
				state := restarted.tenants[tenant]
				if uint64(len(state.records)) != slot-1 || state.slot.ID != "recovery" || state.slot.Generation != 1 || state.activeLineage != ZeroDigest || state.authorityHead != 1 {
					t.Fatal("restart lost exact exclusive recovery ownership or durable prefix")
				}
				if (state.openPrepare != nil) != (kind == KindReplayProgress) {
					t.Fatal("restart fabricated/forgot durable prepared-step identity")
				}
			})
		}
	}
}
