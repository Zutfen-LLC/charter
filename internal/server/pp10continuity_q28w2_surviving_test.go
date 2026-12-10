//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// Q-28 surviving clauses (.1-.6 PARTIAL at d629b119): the existing Q-28
// drill (pp10continuity_delayed_append_drill_test.go) parks four real
// producers before AC dispatch, but its intent leg linearizes BEFORE
// admission (refused at the tenant boundary / superseded lineage nonce,
// admission fences only after the producer exits), it compares producer
// status but not body (the cancel leg's 404 producer contract), and its
// per-mode CAS evidence records codes without the exact
// (recovery id, generation, expected head, expected slot) tuple each
// guard was probed with. This row closes exactly those clauses:
//
//   - append linearization AFTER admission for all four kinds (intent,
//     resolution, forwarding, cancel);
//   - for intent, the already-prepared Phase-0 append (snapshot and CAS
//     view taken before admission, parked inside the producer's
//     tenant-locked window) is dispatched after the admission records
//     land on the AC and is refused by the AC. The guarded
//     svc.Admission boundary cannot race a live intent window (it
//     serializes behind the tenant lock by construction, D-7 refined,
//     §7.6: fresh transitions refuse while admission is active), so the
//     intent leg lands the admission at the AC level with the real
//     operator fence_pending + recovery_admission appends — the AC
//     linearization order Q-28 varies. This is the delayed-append
//     question, NOT the Q-35 successor-retry race, which is not
//     exercised here.
//   - producer HTTP body compared byte-exact per mode (503
//     {"error":"unavailable"}; cancel 404 {"error":"not found"}),
//     plus Cache-Control and no protected bytes;
//   - exact CAS tuple per mode recorded and probed coordinate by
//     coordinate (correct tuple, stale slot, stale head, wrong owner
//     id, wrong generation, missing binding), with exact AC detail
//     per kind; a refreshed serving lookup/append cannot authorize
//     mutation;
//   - no stale append/ack/reopen: PG markers/pending/governing/revoked
//     unchanged, chain length unchanged by every refusal, admitted
//     recovery remains the exclusive owner, all four durable closed
//     projections refuse with measured unknown deltas.

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-28-W2", pp10Q28W2Row})
}

type q28w2WireResult struct {
	Status int
	Code   string
	Detail string
}

// q28w2HoldTransport parks the first matching real producer append
// before HTTP dispatch (mirrors pp10DelayedAppendTransport) and records
// the full AC refusal (status, code, detail) of the released request.
type q28w2HoldTransport struct {
	base    http.RoundTripper
	kind    authority.Kind
	once    sync.Once
	arrived chan authority.AppendRequest
	release chan struct{}
	outcome chan q28w2WireResult
}

func (p *q28w2HoldTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	held := false
	if request.URL.Path == "/append" {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		var appendRequest authority.AppendRequest
		if err := json.Unmarshal(body, &appendRequest); err != nil {
			return nil, err
		}
		if appendRequest.Kind == p.kind {
			p.once.Do(func() { held = true; p.arrived <- appendRequest })
		}
	}
	if held {
		select {
		case <-p.release:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	response, err := p.base.RoundTrip(request)
	if held {
		result := q28w2WireResult{}
		if response != nil {
			result.Status = response.StatusCode
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(body))
			var diagnostic struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			}
			if json.Unmarshal(body, &diagnostic) == nil {
				result.Code, result.Detail = diagnostic.Code, diagnostic.Detail
			}
			if readErr != nil && err == nil {
				err = readErr
			}
		}
		p.outcome <- result
	}
	return response, err
}

func q28w2InstallHold(t *testing.T, fx *pp10ContinuityFixture, r *drillRig, kind authority.Kind) *q28w2HoldTransport {
	t.Helper()
	endpoint := "http://ac/"
	transport := authority.UnixTransport("")
	if r == nil {
		transport = authority.UnixTransport(fx.listener.Addr().String())
	} else {
		endpoint = r.acURL
		transport = r.transport
	}
	hold := &q28w2HoldTransport{base: transport, kind: kind, arrived: make(chan authority.AppendRequest, 1), release: make(chan struct{}), outcome: make(chan q28w2WireResult, 1)}
	fx.serving = authority.NewClient(endpoint, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, hold).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	handler, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.h, fx.http.foreign = handler, handler
	return hold
}

func q28w2RandomID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b[:])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

// q28w2OperatorAdmission lands the recovery admission at the AC level
// (fence_pending P0 + recovery_admission P1, exact operator CAS) while
// the intent producer's tenant-locked window is parked. Returns the
// owner head read back after landing.
func q28w2OperatorAdmission(t *testing.T, fx *pp10ContinuityFixture, mode string) (string, uint64, authority.HeadInfo) {
	t.Helper()
	ctx := fx.http.ctx
	hRef, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("%s: pre-admission head: %v", mode, err)
	}
	id := q28w2RandomID(t)
	gen := hRef.CompletionCount + 1
	admissionReq := authority.AppendRequest{
		Kind: authority.KindRecoveryAdmission, TenantID: fx.http.e.tenant,
		Payload:               mustPP10JSONRaw(t, authority.RecoveryAdmissionPayload{RecoveryID: id, Generation: gen, PriorLineage: hRef.ActiveLineage}),
		ExpectedSlot:          hRef.SlotHead + 2,
		ExpectedAuthorityHead: hRef.AuthorityHead,
		Admission:             &authority.AdmissionBinding{Kind: "recovery", ID: id, Generation: gen},
	}
	p0Payload := mustPP10JSONRaw(t, authority.FencePendingPayload{ControlClass: "recovery", OpID: id, Generation: gen, Request: admissionReq})
	if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{
		Kind: authority.KindFencePending, TenantID: fx.http.e.tenant, Payload: p0Payload,
		ExpectedSlot: hRef.SlotHead + 1, ExpectedAuthorityHead: hRef.AuthorityHead,
	}); err != nil {
		t.Fatalf("%s: fence_pending append: %v", mode, err)
	}
	if _, _, err := fx.operator.Append(ctx, &admissionReq); err != nil {
		t.Fatalf("%s: recovery_admission append: %v", mode, err)
	}
	owned, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("%s: post-admission head: %v", mode, err)
	}
	if owned.ControlSlot.Kind != "recovery" || owned.ControlSlot.ID != id || owned.ControlSlot.Generation != gen ||
		owned.ControlSlot.Stage != "admitted" || owned.SlotHead != hRef.SlotHead+2 ||
		owned.AuthorityHead != hRef.AuthorityHead || !owned.RecoveryActive || owned.ActiveLineage != authority.ZeroDigest {
		t.Fatalf("%s: operator admission did not acquire sole exact control slot: %+v (pre %+v)", mode, owned.ControlSlot, hRef)
	}
	return id, gen, owned
}

func mustPP10JSONRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// q28w2GuardedAdmission is the existing drill's fence(): the guarded
// svc.Admission under the tenant boundary, verifying the sole exact
// next control slot (P0+P1 = +2 slots) against a freshly read head.
func q28w2GuardedAdmission(t *testing.T, fx *pp10ContinuityFixture, mode string) (string, uint64, authority.HeadInfo) {
	t.Helper()
	ctx := fx.http.ctx
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("%s: recovery service: %v", mode, err)
	}
	hRef, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("%s: pre-admission head: %v", mode, err)
	}
	id, gen, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("%s: guarded admission: %v", mode, err)
	}
	owned, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("%s: post-admission head: %v", mode, err)
	}
	if owned.ControlSlot.Kind != "recovery" || owned.ControlSlot.ID != id || owned.ControlSlot.Generation != gen ||
		owned.SlotHead != hRef.SlotHead+2 || owned.AuthorityHead != hRef.AuthorityHead {
		t.Fatalf("%s: guarded admission did not acquire sole exact next control slot", mode)
	}
	return id, gen, owned
}

type q28w2Probe struct {
	Guard               string  `json:"guard"`
	ExpectedSlot        uint64  `json:"expected_slot"`
	ExpectedAuthority   uint64  `json:"expected_authority_head"`
	AdmissionID         *string `json:"admission_id"`
	AdmissionGeneration *uint64 `json:"admission_generation"`
	Code                string  `json:"code"`
	Detail              string  `json:"detail"`
}

// q28w2OperatorCASProbes exercises every coordinate of the exact CAS
// tuple (recovery id / generation / expected head / expected slot)
// with the authentic captured producer payload, keeping every other
// coordinate correct, and returns the per-guard tuple+outcome evidence.
func q28w2OperatorCASProbes(t *testing.T, fx *pp10ContinuityFixture, mode string, captured authority.AppendRequest, originalSlot uint64, owner authority.HeadInfo, exactDetail string) []q28w2Probe {
	t.Helper()
	probes := []q28w2Probe{}
	for _, guard := range []string{"exact-tuple-ordinary-kind", "stale-slot", "stale-head", "wrong-owner-id", "wrong-owner-generation", "missing-binding"} {
		probeReq := captured
		probeReq.ExpectedSlot = owner.SlotHead + 1
		probeReq.ExpectedAuthorityHead = owner.AuthorityHead
		probeReq.Admission = &authority.AdmissionBinding{Kind: owner.ControlSlot.Kind, ID: owner.ControlSlot.ID, Generation: owner.ControlSlot.Generation}
		wantDetail := exactDetail
		switch guard {
		case "stale-slot":
			probeReq.ExpectedSlot = originalSlot
			wantDetail = "expected slot "
		case "stale-head":
			probeReq.ExpectedAuthorityHead = owner.AuthorityHead + 1
			wantDetail = "expected head "
		case "wrong-owner-id":
			probeReq.Admission.ID += "-other"
			wantDetail = "control slot owned by"
		case "wrong-owner-generation":
			probeReq.Admission.Generation++
			wantDetail = "control slot owned by"
		case "missing-binding":
			probeReq.Admission = nil
			wantDetail = "control slot owned by"
		}
		rec := q28w2Probe{Guard: guard, ExpectedSlot: probeReq.ExpectedSlot, ExpectedAuthority: probeReq.ExpectedAuthorityHead}
		if probeReq.Admission != nil {
			idStr := probeReq.Admission.ID
			genVal := probeReq.Admission.Generation
			rec.AdmissionID, rec.AdmissionGeneration = &idStr, &genVal
		}
		_, _, err := fx.operator.Append(fx.http.ctx, &probeReq)
		var api *authority.APIError
		if !errors.As(err, &api) || api.Code != "cas_stale" || !strings.HasPrefix(api.Detail, wantDetail) {
			t.Fatalf("%s: %s guard did not reject at its exact append boundary (want %q): %v", mode, guard, wantDetail, err)
		}
		rec.Code, rec.Detail = api.Code, api.Detail
		probes = append(probes, rec)
	}
	return probes
}

func pp10Q28W2Row(t *testing.T, r *drillRig) string {
	evidence := []map[string]any{}
	for _, mode := range []string{"intent", "resolution", "forwarding", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			member := pp10SurfaceByID(t, surfaces, "M")
			kind := authority.KindRevoke
			actor, method, path := "erin", http.MethodPost, membershipRevokePath(member.Grant)
			wantHTTP := http.StatusServiceUnavailable
			wantBody := "{\"error\":\"unavailable\"}\n"
			exactDetail := "authority append while control slot owned by recovery"
			if mode == "intent" {
				kind = authority.KindIntent
				exactDetail = "intent while control slot owned by recovery"
			}
			if mode == "cancel" {
				kind = authority.KindCancel
				actor = "frank"
				wantHTTP = http.StatusNotFound
				wantBody = "{\"error\":\"not found\"}\n"
				exactDetail = "ordinary cancel while recovery owns the tenant"
			}
			if mode == "forwarding" {
				records.TransitionFault = func(after int) bool { return after == 1 }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, path, "", http.StatusServiceUnavailable)
				records.TransitionFault = nil
				actor, method, path = "alice", http.MethodGet, member.Path
			}
			hold := q28w2InstallHold(t, fx, r, kind)
			ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
			done := make(chan *httptest.ResponseRecorder, 1)
			var releaseOnce sync.Once
			resume := func() { releaseOnce.Do(func() { close(hold.release) }) }
			go func() { done <- fx.http.send(ctx, actor, method, path, "") }()
			joined := false
			t.Cleanup(func() {
				resume()
				cancel()
				if !joined {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("owned delayed request did not exit")
					}
				}
			})
			var captured authority.AppendRequest
			select {
			case captured = <-hold.arrived:
			case <-ctx.Done():
				t.Fatal("real producer never reached requested append boundary")
			}
			before := pp10DelayedState(t, fx, member.Grant)
			headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if captured.Kind != kind || captured.ExpectedSlot != headBefore.SlotHead+1 || captured.ExpectedAuthorityHead != headBefore.AuthorityHead || captured.Admission != nil {
				t.Fatalf("%s: captured request is not an ordinary valid pre-admission CAS: %+v head=%+v", mode, captured, headBefore)
			}
			capturedTuple := map[string]any{
				"expected_slot": captured.ExpectedSlot, "expected_authority_head": captured.ExpectedAuthorityHead, "admission": nil,
			}
			// Admission lands while the producer append is parked;
			// the append linearizes only after admission (Q-28's
			// variable) in every mode.
			var id string
			var generation uint64
			var owned authority.HeadInfo
			linearization := "guarded_admission_while_parked"
			if mode == "intent" {
				id, generation, owned = q28w2OperatorAdmission(t, fx, mode)
				linearization = "operator_ac_admission_while_intent_window_parked"
			} else {
				id, generation, owned = q28w2GuardedAdmission(t, fx, mode)
			}
			resume()
			var response *httptest.ResponseRecorder
			select {
			case response = <-done:
				joined = true
			case <-ctx.Done():
				t.Fatal("delayed producer failed to terminate")
			}
			producerBody := response.Body.String()
			if response.Code != wantHTTP || response.Header().Get("Cache-Control") != "no-store" || producerBody != wantBody || strings.Contains(producerBody, "protected fixture body") {
				t.Fatalf("%s: producer contract mismatch: status=%d want=%d cache=%q body=%q want=%q", mode, response.Code, wantHTTP, response.Header().Get("Cache-Control"), producerBody, wantBody)
			}
			var wire q28w2WireResult
			select {
			case wire = <-hold.outcome:
			case <-ctx.Done():
				t.Fatal("missing actual post-admission append response")
			}
			// Serving appends dispatched after admission are refused
			// by the AC before any mutation: fenced lineage binding.
			if wire.Status == 200 || wire.Code != "forbidden" || wire.Detail != "lineage not the active binding" {
				t.Fatalf("%s: post-admission producer append not refused at AC lineage/CAS boundary: status=%d code=%s detail=%q", mode, wire.Status, wire.Code, wire.Detail)
			}
			if after := pp10DelayedState(t, fx, member.Grant); after != before {
				t.Fatalf("%s: post-admission append changed committed authority state: before=%+v after=%+v", mode, before, after)
			}
			// Exact read-only lookup + refreshed CAS coordinates
			// cannot authorize the stale ordinary request as the
			// current recovery owner (serving class).
			refreshed := captured
			refreshed.ExpectedSlot = owned.SlotHead + 1
			refreshed.ExpectedAuthorityHead = owned.AuthorityHead
			_, _, rerr := fx.serving.Append(fx.http.ctx, &refreshed)
			var api *authority.APIError
			if !errors.As(rerr, &api) || api.Code != "forbidden" || api.Detail != "lineage not the active binding" {
				t.Fatalf("%s: refreshed serving append escaped owner refusal: %v", mode, rerr)
			}
			servingRefreshed := map[string]any{"code": api.Code, "detail": api.Detail}
			// Coordinate-by-coordinate exact-tuple probes (operator
			// class reaches the CAS/ownership checks directly).
			probes := q28w2OperatorCASProbes(t, fx, mode, captured, captured.ExpectedSlot, owned, exactDetail)
			chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := fx.operator.VerifyChain(chain, owned); err != nil {
				t.Fatal(err)
			}
			if len(chain) != int(owned.SlotHead) {
				t.Fatalf("%s: rejected post-admission appends changed chain length: chain=%d owner_slot=%d", mode, len(chain), owned.SlotHead)
			}
			unknownBefore := pp10RefusalUnknowns(t, fx)
			replayClosedSurfaces(t, fx, surfaces)
			unknownDelta := pp10RefusalUnknowns(t, fx) - unknownBefore
			if unknownDelta != len(surfaces) {
				t.Fatalf("%s: M/I/L/A closed releases unknown delta=%d want=%d", mode, unknownDelta, len(surfaces))
			}
			fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(member.Grant), "", http.StatusServiceUnavailable)
			final, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if final.SlotHead != owned.SlotHead || final.AuthorityHead != owned.AuthorityHead || final.ControlSlot != owned.ControlSlot || !final.RecoveryActive {
				t.Fatalf("%s: lookup/refusal changed recovery owner, generation or chain", mode)
			}
			after := pp10DelayedState(t, fx, member.Grant)
			if after != before {
				t.Fatalf("%s: closed retries changed pending/acked/governing/revoked state: before=%+v after=%+v", mode, before, after)
			}
			evidence = append(evidence, map[string]any{
				"case":               mode,
				"producer_kind":      kind,
				"append_linearizes":  "after_admission",
				"linearization_note": linearization,
				"captured_cas":       capturedTuple,
				"admission": map[string]any{
					"recovery_id": id, "generation": generation,
					"slot_head": owned.SlotHead, "authority_head": owned.AuthorityHead,
					"control_kind": owned.ControlSlot.Kind, "control_stage": owned.ControlSlot.Stage,
					"fence_pending_slot": owned.SlotHead - 1,
				},
				"exact_cas_tuple": map[string]any{
					"expected_slot": owned.SlotHead + 1, "expected_authority_head": owned.AuthorityHead,
					"admission": map[string]any{"kind": "recovery", "id": id, "generation": generation},
				},
				"producer_http": map[string]any{
					"status": response.Code, "body": producerBody,
					"cache_control": response.Header().Get("Cache-Control"),
				},
				"wire":              map[string]any{"status": wire.Status, "code": wire.Code, "detail": wire.Detail},
				"serving_refreshed": servingRefreshed,
				"operator_probes":   probes,
				"pg_before":         before,
				"pg_after":          after,
				"unknown_delta":     unknownDelta,
				"chain_slots":       len(chain),
				"surfaces":          len(surfaces),
			})
		})
	}
	if t.Failed() {
		return "FAILED: see preserved Q-28-W2 boundary subcase output"
	}
	if r != nil {
		drillWriteDecisionReceipt(t, r, "Q-28-W2", map[string]any{"cases": evidence})
	} else {
		t.Logf("PP10_Q28W2 %s", mustPP10JSON(t, evidence))
	}
	return "Q-28 surviving clauses: all four kinds (intent, resolution, forwarding, cancel) parked pre-admission linearized appends AFTER admission and were refused by the AC with no append/ack/PG mutation; intent leg dispatched post-admission (operator AC admission while the tenant-locked intent window was parked; fresh-transition D-7 gate refusal is a distinct path and the Q-35 successor race is not exercised); producer bodies compared byte-exact (503 unavailable; cancel 404 not-found contract); exact CAS tuple (recovery id/generation/expected head/slot) recorded and probed coordinate-by-coordinate per mode; refreshed lookup cannot authorize mutation; admitted recovery remained exclusive across all four durable closed projections"
}

func TestPP10Q28W2SurvivingLocal(t *testing.T) { pp10Q28W2Row(t, nil) }
