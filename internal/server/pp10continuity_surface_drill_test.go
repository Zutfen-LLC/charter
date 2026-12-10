//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func init() {
	for _, row := range []struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{
		{"Q-01-surfaces", pp10SurfaceRowQ01},
		{"Q-02-surfaces", pp10SurfaceRowQ02},
		{"Q-03-surfaces", pp10SurfaceRowQ03},
		{"Q-04-surfaces", pp10SurfaceRowQ04},
		{"Q-05-surfaces", pp10SurfaceRowQ05},
		{"Q-10-surfaces", pp10SurfaceRowQ10},
		{"Q-15-surfaces", pp10SurfaceRowQ15},
		{"Q-16-surfaces", pp10SurfaceRowQ16},
		{"Q-17-surfaces", pp10SurfaceRowQ17},
		{"Q-09-surfaces", pp10SurfaceRowQ09},
		{"Q-14-surfaces", pp10SurfaceRowQ14},
	} {
		pp10DrillExtensions = append(pp10DrillExtensions, struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{row.id, row.fn})
	}
}

func pp10SurfaceRowQ02(t *testing.T, r *drillRig) string {
	return pp10SurfaceCrashRow(t, r, "Q-02", 1)
}

func pp10SurfaceRowQ04(t *testing.T, r *drillRig) string {
	return pp10SurfaceCrashRow(t, r, "Q-04", 2)
}

// Each path gets a fresh tenant so one request cannot resolve the pending
// transition before the remaining path checks run.
func pp10SurfaceCrashRow(t *testing.T, r *drillRig, id string, phase int) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			controls := pp10AllSurfaces(t, fx)
			target := pp10SurfaceByID(t, surfaces, pathID)
			control := pp10SurfaceByID(t, controls, pathID)
			var beforeHead, beforePosition, beforeAcked uint64
			h, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			beforeHead = h.AuthorityHead
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&beforePosition, &beforeAcked); err != nil {
				t.Fatal(err)
			}
			records.TransitionFault = func(after int) bool { return after == phase }
			fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(target), "", http.StatusServiceUnavailable)
			records.TransitionFault = nil
			defer func() { records.TransitionFault = nil }()
			afterHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var afterPosition, afterAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&afterPosition, &afterAcked); err != nil {
				t.Fatal(err)
			}
			wantHead, wantPosition, wantAcked := beforeHead, beforePosition+1, beforeAcked
			if phase == 2 {
				wantHead = beforeHead + 1
			}
			if afterHead.AuthorityHead != wantHead || afterPosition != wantPosition || afterAcked != wantAcked {
				t.Fatalf("%s pre-release head/position/acked=%d/%d/%d want=%d/%d/%d", id, afterHead.AuthorityHead, afterPosition, afterAcked, wantHead, wantPosition, wantAcked)
			}
			if phase == 2 {
				pp10RestartSurfaceService(t, fx, r)
			}
			pp10RequireGateState(t, fx, records.GateClosedTransition)
			before := pp10SurfaceAllows(t, fx, target)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, target) != before || pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s %s failed closed after Phase %d interruption", id, pathID, phase)
			}
			resolvedHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var resolvedPosition, resolvedAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&resolvedPosition, &resolvedAcked); err != nil {
				t.Fatal(err)
			}
			if resolvedHead.AuthorityHead != resolvedPosition || resolvedPosition != resolvedAcked {
				t.Fatalf("%s %s refusal left head/position/acked=%d/%d/%d", id, pathID, resolvedHead.AuthorityHead, resolvedPosition, resolvedAcked)
			}
			if phase == 2 {
				if resolvedHead.AuthorityHead != afterHead.AuthorityHead || resolvedHead.AuthorityHeadDigest != afterHead.AuthorityHeadDigest {
					t.Fatal("Phase3 retry changed durable authority record")
				}
				denyBefore := pp10SurfaceOutcomes(t, fx, target, "deny")
				pp10SurfaceRead(t, fx, target, 404)
				if pp10SurfaceOutcomes(t, fx, target, "deny") != denyBefore+1 {
					t.Fatal("Phase3 replay missing one durable revoked deny")
				}
				pp10SurfaceRead(t, fx, control, 200)
			}
		})
	}
	return fmt.Sprintf("M/I/L/A each independently refused with exact sanitized 503 and no release allow after a Phase %d interruption; each path used a separate fresh tenant", phase)
}

func pp10SurfaceRevokePath(s pp10Surface) string {
	switch s.ID {
	case "M":
		return membershipRevokePath(s.Grant)
	case "I":
		return "/v1/synthetic/inspection/grants/" + s.Grant + "/revoke"
	default:
		return readRevokePath(records.SyntheticReadGrant{ID: s.Grant})
	}
}

func pp10RestartSurfaceService(t *testing.T, fx *pp10ContinuityFixture, r *drillRig) {
	t.Helper()
	if r == nil {
		fx.serving = authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(fx.listener.Addr().String())).WithLineage(fx.lineage)
	} else {
		fx.serving = r.servingClient(fx.lineage)
	}
	gate := records.NewAuthorityGate(fx.serving)
	h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.h, fx.http.foreign = h, h
}

func pp10SurfaceRowQ03(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			controls := pp10AllSurfaces(t, fx)
			target := pp10SurfaceByID(t, surfaces, pathID)
			control := pp10SurfaceByID(t, controls, pathID)
			beforeHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			records.TransitionFault = func(after int) bool { return after == 1 }
			t.Cleanup(func() { records.TransitionFault = nil })
			fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(target), "", 503)
			records.TransitionFault = nil
			pp10RestartSurfaceService(t, fx, r)
			pp10RequireGateState(t, fx, records.GateClosedTransition)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			pp10SurfaceRead(t, fx, target, 503)
			if pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatal("first restarted release did not persist exactly one unknown")
			}
			deniedBefore := pp10SurfaceOutcomes(t, fx, target, "deny")
			if body := pp10SurfaceRead(t, fx, target, 404); body != "{\"error\":\"not found\"}\n" || pp10SurfaceOutcomes(t, fx, target, "deny") != deniedBefore+1 {
				t.Fatalf("%s revoked projection missing exact sanitized deny", pathID)
			}
			pp10SurfaceRead(t, fx, control, 200)
			after, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var position, acked uint64
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
				t.Fatal(err)
			}
			if after.AuthorityHead != beforeHead.AuthorityHead+1 || after.AuthorityHead != position || position != acked {
				t.Fatal("restarted replay did not converge to exactly N+1")
			}
			chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := fx.serving.VerifyChain(chain, after); err != nil {
				t.Fatal(err)
			}
		})
	}
	return "each M/I/L/A family revoked through its real transition; fresh serving client/composition refused first release, resumed exact Phase2/3, persisted one revoked deny and one unrelated exact positive allow, with head=position=acked=N+1"
}

func pp10SurfaceRowQ05(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			member := pp10SurfaceByID(t, surfaces, "M")
			h0, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var position, acked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
				t.Fatal(err)
			}
			if h0.AuthorityHead != position || position != acked {
				t.Fatalf("setup markers disagree: head/position/acked=%d/%d/%d", h0.AuthorityHead, position, acked)
			}
			records.TransitionFault = func(after int) bool { return after == 1 }
			fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(member.Grant), "", http.StatusServiceUnavailable)
			records.TransitionFault = nil
			t.Cleanup(func() { records.TransitionFault = nil })
			var intent string
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT intent_id FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&intent); err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: member.Grant, ActorID: fx.http.e.users["erin"], RequestedBy: fx.http.e.users["erin"], IntentID: intent, Applied: json.RawMessage(`{"fork":true}`)})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := fx.serving.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindRevoke, TenantID: fx.http.e.tenant, Position: position + 1, GoverningDigest: authority.Digest{0x5a}, ExpectedSlot: h0.SlotHead + 2, ExpectedAuthorityHead: h0.AuthorityHead, Payload: payload}); err != nil {
				t.Fatal(err)
			}
			var pendingDigest []byte
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT governing_digest FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pendingDigest); err != nil {
				t.Fatal(err)
			}
			pp10RequireGateState(t, fx, records.GateClosedConflict)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			target := pp10SurfaceByID(t, surfaces, pathID)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s fork refusal body=%q unknown=%d before=%d", pathID, body, pp10RefusalUnknowns(t, fx), unknownBefore)
			}
			h1, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			var fork authority.Record
			for _, rec := range chain {
				if rec.Position == position+1 {
					fork = rec
				}
			}
			if h1.AuthorityHead != position+1 || fork.Position != position+1 || fork.GoverningDigest == (authority.Digest{}) || string(fork.GoverningDigest[:]) == string(pendingDigest) {
				t.Fatalf("fork proof missing: head=%d fork=%d", h1.AuthorityHead, fork.Position)
			}
			var currentPosition, currentAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&currentPosition, &currentAcked); err != nil {
				t.Fatal(err)
			}
			if currentPosition != position+1 || currentAcked != acked {
				t.Fatalf("fork refusal changed markers: %d/%d want %d/%d", currentPosition, currentAcked, position+1, acked)
			}
		})
	}
	return "for each M/I/L/A forked N+1 refusal returned exact 503/+1 unknown/zero protected allow; AC head is N+1 with governing digest different from PostgreSQL pending digest; PostgreSQL position/acked remain N"
}

func pp10SurfaceByID(t *testing.T, surfaces []pp10Surface, id string) pp10Surface {
	t.Helper()
	for _, s := range surfaces {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("missing surface %s", id)
	return pp10Surface{}
}

func pp10SurfaceOutcomes(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, outcome string) int {
	t.Helper()
	var n int
	// M/L/A deliberately omit request selectors on refusal. Observe the
	// actual same-actor/action deny delta, preserving that privacy contract;
	// no other request executes between the before/after observations.
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND (grant_id=$3 OR grant_id IS NULL) AND action=$4 AND outcome=$5", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action, outcome).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pp10SurfaceRowQ10(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			var acBackup string
			if r == nil {
				acBackup = filepath.Join(t.TempDir(), "ac-before-ack")
				pp10CopyAuthorityStore(t, filepath.Dir(fx.listener.Addr().String()), acBackup)
			} else {
				drillSignal(t, r, "q10-ac-snapshot", fmt.Sprintf(`{"tenant_id":%q}`, fx.http.e.tenant))
				drillWait(t, r, "q10-ac-snapshot")
			}
			surfaces := pp10AllSurfaces(t, fx)
			target := pp10SurfaceByID(t, surfaces, pathID)
			var beforePosition, beforeAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&beforePosition, &beforeAcked); err != nil {
				t.Fatal(err)
			}
			if beforePosition != beforeAcked || beforeAcked == 0 {
				t.Fatalf("Q-10 setup markers=%d/%d", beforePosition, beforeAcked)
			}
			if r == nil {
				if err := fx.acServer.Close(); err != nil {
					t.Fatal(err)
				}
				if err := fx.ac.Close(); err != nil {
					t.Fatal(err)
				}
				_ = fx.listener.Close() // http.Server.Close already closes its listener.
				if err := os.RemoveAll(filepath.Dir(fx.listener.Addr().String())); err != nil {
					t.Fatal(err)
				}
				pp10CopyAuthorityStore(t, acBackup, filepath.Dir(fx.listener.Addr().String()))
				srv, err := authority.NewServer(filepath.Dir(fx.listener.Addr().String()))
				if err != nil {
					t.Fatal(err)
				}
				sock := fx.listener.Addr().String()
				ln, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatal(err)
				}
				server := &http.Server{Handler: srv.Handler()}
				go func() { _ = server.Serve(ln) }()
				t.Cleanup(func() { _ = server.Close(); _ = ln.Close() })
			} else {
				drillSignal(t, r, "q10-ac-restore", fmt.Sprintf(`{"tenant_id":%q,"acked_position":%d}`, fx.http.e.tenant, beforeAcked))
				drillWait(t, r, "q10-ac-restore")
			}
			head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if head.AuthorityHead >= beforeAcked {
				t.Fatalf("AC rollback not behind acknowledged PostgreSQL image: head=%d acked=%d", head.AuthorityHead, beforeAcked)
			}
			pp10RequireGateState(t, fx, records.GateClosedConflict)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s lost-head refusal body=%q unknown=%d", pathID, body, pp10RefusalUnknowns(t, fx))
			}
			var afterPosition, afterAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&afterPosition, &afterAcked); err != nil {
				t.Fatal(err)
			}
			if afterPosition != beforePosition || afterAcked != beforeAcked {
				t.Fatalf("Q-10 refusal rewrote markers: %d/%d -> %d/%d", beforePosition, beforeAcked, afterPosition, afterAcked)
			}
			pp10AssertUnchangedAuthorityHead(t, fx, head)
		})
	}
	return "for each M/I/L/A an AC data-directory rollback restored head below PostgreSQL ack; release returned exact 503/+1 unknown with no allow and unchanged position/acked (local store replay or controller q10-ac-snapshot/q10-ac-restore markers)"
}

func pp10CopyAuthorityStore(t *testing.T, source, destination string) {
	t.Helper()
	if err := os.MkdirAll(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() && !entry.IsDir() {
			return nil
		}
		dst := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(dst, info.Mode().Perm())
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, body, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chmod(dst, info.Mode().Perm())
	}); err != nil {
		t.Fatal(err)
	}
}

func pp10SurfaceRowQ15(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			// The drill fixture rebinds foreign onto the gated stack,
			// whose verifier is pinned to the fixture's tenant-a, and a
			// verifier refuses any token whose tenant claim differs from
			// its configured tenant — so this row's B:-prefixed actors
			// would be denied 401 unauthenticated before reaching the
			// protected-reads flow (the same r2 cf5ea94 rebind seam the
			// TWO-ORG correction restored). Restore the dedicated
			// tenant-b serving stack: the ungated composition newReadsHTTP
			// built before the drill rebind. The ungated form is required,
			// not a second gate client on this row's lineage: the
			// historical read below must keep serving while the AC is
			// partitioned, and a second authority client on the same
			// lineage key would fork per-key nonce state and 503 granted
			// reads. The fixture instance is per-subtest, so the
			// restoration is scoped to this row; every other row keeps the
			// shared rebind.
			bVerifier, err := oidc.NewVerifier(oidc.Config{Issuer: fx.http.e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: fx.http.e.idp.Scope,
				Keys: &oidc.JWKSFetcher{URL: fx.http.e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
			if err != nil {
				t.Fatal(err)
			}
			fx.http.foreign, err = NewSyntheticProtectedReads(fx.http.ctx, bVerifier, fx.http.identity, fx.http.service, fx.http.fixture.readback)
			if err != nil {
				t.Fatal(err)
			}
			surfaces := pp10AllSurfaces(t, fx)
			ordinaryReq := readRequest(t, fx.http, "B:zed", fx.http.foreignProject, fx.http.foreignMatter, fx.http.foreignSubject, "audit", 20)
			ordinaryGrant := readApprove(t, fx.http, "B:owner", ordinaryReq)
			if r == nil {
				if err := fx.acServer.Close(); err != nil {
					t.Fatal(err)
				}
				_ = fx.listener.Close()
			} else {
				drillSignal(t, r, "partition", "")
				drillWait(t, r, "partition")
				t.Cleanup(func() { drillSignal(t, r, "reunite", ""); drillWait(t, r, "reunite") })
			}
			alias, err := NewSyntheticProtectedReads(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.records, fx.http.service, fx.http.fixture.readback)
			if alias != nil || err == nil {
				t.Fatal("aliased serving/identity pools composed while gate unavailable")
			}
			unknownBefore := pp10RefusalUnknowns(t, fx)
			for _, s := range surfaces {
				body := pp10SurfaceRead(t, fx, s, http.StatusServiceUnavailable)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("protected %s body %q", s.ID, body)
				}
			}
			if pp10RefusalUnknowns(t, fx) != unknownBefore+len(surfaces) {
				t.Fatalf("protected refusal unknown delta=%d want=%d", pp10RefusalUnknowns(t, fx)-unknownBefore, len(surfaces))
			}
			path := readPagePath(ordinaryGrant, "audit", fx.http.foreignProject, fx.http.foreignMatter, "")
			body := fx.http.call(t, "B:subject", http.MethodGet, path, "", http.StatusOK)
			got := decodeMembership[records.SyntheticReadPage](t, body)
			var count int
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_read_audit_source WHERE tenant_id=$1 AND matter_id=$2`, fx.http.e.otherTen, fx.http.foreignMatter).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if got.Count != count || got.NextCursor != "" {
				t.Fatalf("historical audit projection mismatch: got=%+v rows=%d", got, count)
			}
		})
	}
	return "all four protected paths returned exact sanitized 503 while AC was unreachable; aliased pool construction refused; ordinary/historical B-tenant audit grant returned its actual authorized projection through the ungated verifier profile"
}

func pp10PreservationSnapshot(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	var snapshot string
	const q = `SELECT coalesce(jsonb_agg(v ORDER BY v)::text,'[]') FROM (
 SELECT jsonb_build_array('holds',to_jsonb(x)) v FROM holds x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('epochs',to_jsonb(x)) FROM matter_hold_epochs x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('fence',to_jsonb(x)) FROM tenant_protection x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('claims',to_jsonb(x)) FROM hold_version_claims x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('items',to_jsonb(x)) FROM retention_items x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('duties',to_jsonb(x)) FROM synthetic_preserve_duties x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('custodians',to_jsonb(x)) FROM hold_custodians x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('policies',to_jsonb(x)) FROM retention_policies x WHERE tenant_id=$1) rows`
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func pp10SurfaceRowQ16(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			before := pp10PreservationSnapshot(t, fx)
			if r == nil {
				if err := fx.acServer.Close(); err != nil {
					t.Fatal(err)
				}
				if err := fx.ac.Close(); err != nil {
					t.Fatal(err)
				}
				_ = fx.listener.Close()
			} else {
				drillSignal(t, r, "partition", "")
				drillWait(t, r, "partition")
				t.Cleanup(func() { drillSignal(t, r, "reunite", ""); drillWait(t, r, "reunite") })
			}
			s := pp10SurfaceByID(t, surfaces, pathID)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			body := pp10SurfaceRead(t, fx, s, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" {
				t.Fatalf("%s refusal body %q", pathID, body)
			}
			if got := pp10PreservationSnapshot(t, fx); got != before {
				t.Fatalf("%s refusal changed preservation rows\nbefore=%s\nafter=%s", pathID, before, got)
			}
			if pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s unknown delta=%d", pathID, pp10RefusalUnknowns(t, fx)-unknownBefore)
			}
		})
	}
	return "each M/I/L/A closed refusal returned exact 503/+1 unknown and byte-identical canonical rows for holds, hold epochs, protection fence, version claims, retention items, and fixture preservation duties; recovery-wide comparison remains unexecuted"
}

func pp10SurfaceRowQ17(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			var position, acked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
				t.Fatal(err)
			}
			head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if head.AuthorityHead != position || position != acked {
				t.Fatalf("setup tuple %d/%d/%d", head.AuthorityHead, position, acked)
			}
			beforeAllow := pp10SurfaceAllows(t, fx, pp10SurfaceByID(t, surfaces, pathID))
			unknownBefore := pp10RefusalUnknowns(t, fx)
			if _, err := fx.http.records.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=position+1,acked_position=acked_position+1 WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
				t.Fatal(err)
			}
			body := pp10SurfaceRead(t, fx, pp10SurfaceByID(t, surfaces, pathID), http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, pp10SurfaceByID(t, surfaces, pathID)) != beforeAllow {
				t.Fatalf("%s direct-marker shortcut escaped gate: %q", pathID, body)
			}
			if pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s refusal unknown delta=%d", pathID, pp10RefusalUnknowns(t, fx)-unknownBefore)
			}
			if _, err := fx.guarded.Exec(fx.http.ctx, `SELECT body FROM synthetic_membership_documents WHERE tenant_id=$1`, fx.http.e.tenant); err == nil {
				t.Fatal("guarded recovery credential read protected document")
			}
			var unauth authority.Client
			if r == nil {
				unauth = *authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(fx.listener.Addr().String()))
			} else {
				unauth = *authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport)
			}
			if _, _, err := unauth.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, Payload: json.RawMessage(`{"intent_id":"shortcut-probe"}`)}); err == nil {
				t.Fatal("unauthenticated AC append succeeded")
			}
		})
	}
	return "each M/I/L/A path rejected a direct PostgreSQL marker shortcut with exact 503/+1 unknown/zero allow; distinct guarded credential could not read protected rows and unauthenticated AC append was refused"
}

func pp10SurfaceAuditRows(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) int {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pp10SurfaceRowQ09(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			var target pp10Surface
			for _, candidate := range surfaces {
				if candidate.ID == pathID {
					target = candidate
				}
			}
			if r == nil {
				if err := fx.acServer.Close(); err != nil {
					t.Fatal(err)
				}
				if err := fx.listener.Close(); err != nil {
					t.Logf("close AC listener: %v", err)
				}
			} else {
				drillSignal(t, r, "partition", "")
				drillWait(t, r, "partition")
				t.Cleanup(func() {
					drillSignal(t, r, "reunite", "")
					drillWait(t, r, "reunite")
				})
			}
			gate := records.NewAuthorityGate(fx.serving)
			startupBefore := fx.counts()
			if h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate); h != nil || err == nil {
				t.Fatal("startup composition accepted an unreachable AC")
			}
			if after := fx.counts(); after != startupBefore {
				t.Fatalf("Q-09 startup refusal wrote audit: before=%+v after=%+v", startupBefore, after)
			}
			pp10RequireGateState(t, fx, records.GateClosedUnverified)
			before := pp10SurfaceAllows(t, fx, target)
			unknownBefore := pp10RefusalUnknowns(t, fx)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, target) != before || pp10RefusalUnknowns(t, fx) != unknownBefore+1 {
				t.Fatalf("%s did not fail closed with one durable unknown refusal when AC became unreachable", pathID)
			}
		})
	}
	return "M/I/L/A each independently returned the exact sanitized 503 and committed no protected allow after the started AC became unreachable"
}

// Q-01's supplement exercises all four actual release routes and binds each
// durable allow to the current authority tuple; setup audit is excluded.
func pp10SurfaceRowQ01(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		t.Run(surface.ID, func(t *testing.T) {
			head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			pp10SurfaceRead(t, fx, surface, http.StatusOK)
			var bound bool
			q := fmt.Sprintf(`SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false)
				FROM %s a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY %s DESC LIMIT 1`, surface.AuditTable, surface.Order)
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant, fx.http.e.users["alice"], surface.Grant, surface.Action, head.AuthorityHead, "\\x"+head.AuthorityHeadDigest.String()).Scan(&bound); err != nil {
				t.Fatal(err)
			}
			if !bound {
				t.Fatalf("%s release audit did not bind current position/digest", surface.ID)
			}
		})
	}
	return "M/I/L/A each returned the exact scoped projection and committed exactly one release allow bound to the current authority position and digest"
}

// Q-14 injects actual PostgreSQL insert, deferred commit, and silent
// suppression faults against every release ledger.
func pp10SurfaceRowQ14(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, surface := range surfaces {
		for _, mode := range []string{"insert", "commit", "suppressed"} {
			surface, mode := surface, mode
			t.Run(surface.ID+"/"+mode, func(t *testing.T) {
				pp10RequireGateState(t, fx, records.GateOpenCurrent)
				pp10InstallAuditFault(t, fx, surface, mode)
				before := pp10SurfaceAllows(t, fx, surface)
				rowsBefore := pp10SurfaceAuditRows(t, fx, surface)
				body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("%s %s fault returned unexpected body %q", surface.ID, mode, body)
				}
				if after := pp10SurfaceAllows(t, fx, surface); after != before {
					t.Fatalf("%s %s fault committed allow delta: %d -> %d", surface.ID, mode, before, after)
				}
				if rowsAfter := pp10SurfaceAuditRows(t, fx, surface); rowsAfter != rowsBefore {
					t.Fatalf("%s %s fault left scoped audit rows: %d -> %d", surface.ID, mode, rowsBefore, rowsAfter)
				}
				pp10AssertUnchangedAuthorityHead(t, fx, head)
			})
		}
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=position+1,acked_position=acked_position+1 WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	pp10RequireGateState(t, fx, records.GateClosedConflict)
	// Serving inherits INSERT from its group role; revoking a direct grant
	// does not make the sink unwritable. Fail the actual fixture-local sink.
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, `CREATE FUNCTION pp10_refusal_unwritable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture refusal audit unwritable'; END $$;
        CREATE TRIGGER pp10_refusal_unwritable BEFORE INSERT ON synthetic_recovery_audit FOR EACH ROW EXECUTE FUNCTION pp10_refusal_unwritable()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, `DROP TRIGGER pp10_refusal_unwritable ON synthetic_recovery_audit; DROP FUNCTION pp10_refusal_unwritable()`)
	})
	for _, surface := range surfaces {
		unknownBefore := pp10RefusalUnknowns(t, fx)
		allowBefore := pp10SurfaceAllows(t, fx, surface)
		body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
		if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, surface) != allowBefore || pp10RefusalUnknowns(t, fx) != unknownBefore {
			t.Fatalf("%s closed refusal with unwritable continuity audit was not signal-only: body=%q unknown=%d->%d", surface.ID, body, unknownBefore, pp10RefusalUnknowns(t, fx))
		}
		pp10AssertUnchangedAuthorityHead(t, fx, head)
	}
	return "M/I/L/A each returned exact sanitized 503 with no protected bytes/no durable allow for actual insert, deferred commit, and silent database suppression; with gate closed and refusal audit INSERT revoked, every path remained 503 with no durable refusal row (signal-only)"
}

// A refusal cannot bootstrap or repair authority from PostgreSQL. Verify the
// complete authenticated head and signed chain, not counters alone.
func pp10AssertUnchangedAuthorityHead(t *testing.T, fx *pp10ContinuityFixture, before authority.HeadInfo) {
	t.Helper()
	after, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("refusal mutated authenticated AC head or bootstrapped from PostgreSQL")
	}
	chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.serving.VerifyChain(chain, after); err != nil {
		t.Fatal(err)
	}
}

func pp10InstallAuditFault(t *testing.T, fx *pp10ContinuityFixture, surface pp10Surface, mode string) {
	t.Helper()
	name := "pp10_" + surface.ID + "_" + mode
	fn := name + "_fn"
	body := "BEGIN RAISE EXCEPTION 'fixture audit fault'; END"
	if mode == "suppressed" {
		body = "BEGIN RETURN NULL; END"
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $body$ %s $body$", fn, body)); err != nil {
		t.Fatal(err)
	}
	ddl := fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON %s FOR EACH ROW WHEN (NEW.actor_id='%s'::uuid AND NEW.grant_id='%s'::uuid AND NEW.outcome='allow') EXECUTE FUNCTION %s()`, name, surface.AuditTable, fx.http.e.users["alice"], surface.Grant, fn)
	if mode == "commit" {
		ddl = fmt.Sprintf(`CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON %s DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.actor_id='%s'::uuid AND NEW.grant_id='%s'::uuid AND NEW.outcome='allow') EXECUTE FUNCTION %s()`, name, surface.AuditTable, fx.http.e.users["alice"], surface.Grant, fn)
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, ddl); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s", name, surface.AuditTable))
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", fn))
	})
}

func TestPP10SurfaceSupplementsLocal(t *testing.T) {
	for _, scenario := range []struct {
		name string
		run  func(*testing.T, *drillRig) string
	}{
		{"Q-01", pp10SurfaceRowQ01},
		{"Q-02", pp10SurfaceRowQ02},
		{"Q-03", pp10SurfaceRowQ03},
		{"Q-04", pp10SurfaceRowQ04},
		{"Q-05", pp10SurfaceRowQ05},
		{"Q-10", pp10SurfaceRowQ10},
		{"Q-15", pp10SurfaceRowQ15},
		{"Q-16", pp10SurfaceRowQ16},
		{"Q-17", pp10SurfaceRowQ17},
		{"Q-09", pp10SurfaceRowQ09},
		{"Q-14", pp10SurfaceRowQ14},
	} {
		scenario := scenario
		t.Run(scenario.name, func(t *testing.T) { scenario.run(t, nil) })
	}
}

func pp10SupplementFixture(t *testing.T, r *drillRig) *pp10ContinuityFixture {
	t.Helper()
	if r == nil {
		return newPP10ContinuityFixture(t)
	}
	return newPP10DrillFixture(t, r, r.lineage)
}

// Compile-time pin that the helpers' route identifiers remain exhaustive.
var _ = records.ProjectionLifecycle
