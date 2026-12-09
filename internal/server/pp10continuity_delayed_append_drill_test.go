//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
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

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-28", pp10DelayedAppendRow})
}

type pp10DelayedWireResult struct {
	Status int
	Code   string
}
type pp10DelayedAppendTransport struct {
	base    http.RoundTripper
	kind    authority.Kind
	once    sync.Once
	arrived chan authority.AppendRequest
	release chan struct{}
	outcome chan pp10DelayedWireResult
}

// Hold a real, already authenticated producer request immediately before its
// HTTP dispatch. All backend serialization, admission and append CAS remain real.
func (p *pp10DelayedAppendTransport) RoundTrip(request *http.Request) (*http.Response, error) {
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
		result := pp10DelayedWireResult{}
		if response != nil {
			result.Status = response.StatusCode
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(body))
			var diagnostic struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(body, &diagnostic) == nil {
				result.Code = diagnostic.Code
			}
			if readErr != nil && err == nil {
				err = readErr
			}
		}
		p.outcome <- result
	}
	return response, err
}

func pp10InstallDelayedAppend(t *testing.T, fx *pp10ContinuityFixture, r *drillRig, kind authority.Kind) *pp10DelayedAppendTransport {
	t.Helper()
	endpoint := "http://ac/"
	transport := authority.UnixTransport("")
	if r == nil {
		transport = authority.UnixTransport(fx.listener.Addr().String())
	} else {
		endpoint = r.acURL
		transport = r.transport
	}
	hold := &pp10DelayedAppendTransport{base: transport, kind: kind, arrived: make(chan authority.AppendRequest, 1), release: make(chan struct{}), outcome: make(chan pp10DelayedWireResult, 1)}
	fx.serving = authority.NewClient(endpoint, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, hold).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	handler, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.h, fx.http.foreign = handler, handler
	return hold
}

type pp10DelayedPGState struct {
	Position, Acknowledged uint64
	Pending                int
	Governing              authority.Digest
	Revoked                bool
}

func pp10DelayedState(t *testing.T, fx *pp10ContinuityFixture, grant string) pp10DelayedPGState {
	t.Helper()
	var state pp10DelayedPGState
	db := fx.http.e.st.DB
	if err := db.QueryRow(fx.http.ctx, `SELECT position,acked_position,(SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1) FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&state.Position, &state.Acknowledged, &state.Pending); err != nil {
		t.Fatal(err)
	}
	var err error
	state.Governing, err = records.GoverningDigest(fx.http.ctx, db, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(fx.http.ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, grant).Scan(&state.Revoked); err != nil {
		t.Fatal(err)
	}
	return state
}

// The stale serving proof is stopped by C7 before CAS. Independently exercise
// each CAS coordinate with the real guarded operator, keeping the authentic
// producer payload valid and every other coordinate correct.
func pp10DelayedOperatorCAS(t *testing.T, fx *pp10ContinuityFixture, captured authority.AppendRequest, oldSlot uint64, owner authority.HeadInfo) map[string]string {
	t.Helper()
	results := map[string]string{}
	for _, guard := range []string{"slot", "head", "owner-id", "owner-generation", "ordinary-after-exact-owner"} {
		probe := captured
		probe.ExpectedSlot = owner.SlotHead + 1
		probe.ExpectedAuthorityHead = owner.AuthorityHead
		probe.Admission = &authority.AdmissionBinding{Kind: owner.ControlSlot.Kind, ID: owner.ControlSlot.ID, Generation: owner.ControlSlot.Generation}
		wantDetail := "control slot owned by"
		switch guard {
		case "slot":
			probe.ExpectedSlot = oldSlot
			wantDetail = "expected slot "
		case "head":
			probe.ExpectedAuthorityHead = owner.AuthorityHead + 1
			wantDetail = "expected head "
		case "owner-id":
			probe.Admission.ID += "-other"
		case "owner-generation":
			probe.Admission.Generation++
		case "ordinary-after-exact-owner":
			switch probe.Kind {
			case authority.KindIntent:
				wantDetail = "intent while control slot owned by"
			case authority.KindCancel:
				wantDetail = "ordinary cancel while recovery owns"
			default:
				wantDetail = "authority append while control slot owned by"
			}
		}
		_, _, err := fx.operator.Append(fx.http.ctx, &probe)
		var api *authority.APIError
		if !errors.As(err, &api) || api.Code != "cas_stale" || !strings.HasPrefix(api.Detail, wantDetail) {
			t.Fatalf("%s guard did not reject at its exact append boundary: %v", guard, err)
		}
		results[guard] = api.Code + ": " + api.Detail
	}
	return results
}

func pp10DelayedAppendRow(t *testing.T, r *drillRig) string {
	evidence := []map[string]any{}
	for _, mode := range []string{"intent", "resolution", "forwarding", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			member := pp10SurfaceByID(t, surfaces, "M")
			kind := authority.KindRevoke
			actor, method, path := "erin", http.MethodPost, membershipRevokePath(member.Grant)
			wantHTTP := 503
			if mode == "intent" {
				kind = authority.KindIntent
			}
			if mode == "cancel" {
				kind = authority.KindCancel
				actor = "frank"
				wantHTTP = 404
			}
			if mode == "forwarding" {
				records.TransitionFault = func(after int) bool { return after == 1 }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, path, "", 503)
				records.TransitionFault = nil
				actor, method, path = "alice", http.MethodGet, member.Path
			}
			hold := pp10InstallDelayedAppend(t, fx, r, kind)
			ctx, cancel := context.WithTimeout(fx.http.ctx, 12*time.Second)
			done := make(chan *httptest.ResponseRecorder, 1)
			var release sync.Once
			resume := func() { release.Do(func() { close(hold.release) }) }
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
				t.Fatal("captured request is not an ordinary valid pre-admission CAS")
			}
			var owned authority.HeadInfo
			var id string
			var generation uint64
			// fence acquires the recovery admission and verifies it took the
			// sole exact next control slot relative to a freshly read head.
			fence := func() {
				svc, ferr := recovery.NewService(fx.operator, fx.guarded)
				if ferr != nil {
					t.Fatal(ferr)
				}
				hRef, herr := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
				if herr != nil {
					t.Fatal(herr)
				}
				var aerr error
				id, generation, aerr = svc.Admission(fx.http.ctx, fx.http.e.tenant)
				if aerr != nil {
					t.Fatal(aerr)
				}
				var oerr error
				owned, oerr = fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
				if oerr != nil {
					t.Fatal(oerr)
				}
				// The admission takes the control slot as the second record of its
				// own atomic acquisition: its fence_pending (P0) companion holds the
				// intermediate slot, so the owning readback sits exactly two slots
				// past the freshly read head.
				if owned.ControlSlot.Kind != "recovery" || owned.ControlSlot.ID != id || owned.ControlSlot.Generation != generation || owned.SlotHead != hRef.SlotHead+2 || owned.AuthorityHead != hRef.AuthorityHead {
					t.Fatal("actual admission did not acquire the sole exact next control slot")
				}
			}
			if mode == "intent" {
				// Phase-0 intent appends run INSIDE the producer's
				// tenant-locked transaction, so an admission can no longer
				// fence while one is parked: the fence-safe boundary
				// serializes the admission behind the producer, exactly as
				// the shared row lock requires. The stale-CAS construction
				// instead advances the authority slot through this
				// lock-free ordinary append while the producer is parked;
				// the admission fences after the producer's refused append,
				// at the exact next slot.
				pp10AppendSyntheticIntent(t, fx, "q28-intent-slot-advance", "00000000-0000-4000-8000-000000000028")
			} else {
				fence()
			}
			resume()
			var response *httptest.ResponseRecorder
			select {
			case response = <-done:
				joined = true
			case <-ctx.Done():
				t.Fatal("delayed producer failed to terminate")
			}
			if response.Code != wantHTTP || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("producer response=%d want=%d", response.Code, wantHTTP)
			}
			var wire pp10DelayedWireResult
			select {
			case wire = <-hold.outcome:
			case <-ctx.Done():
				t.Fatal("missing actual stale append response")
			}
			allowed := wire.Code == "cas_stale" || wire.Code == "forbidden"
			if mode == "intent" {
				// The Phase-0 construction: the advancing same-lineage
				// append supersedes the held request's lineage proof
				// nonce, so the AC refuses the released request as
				// unauthorized before its CAS — an equally fail-closed
				// stale-request refusal that changes no committed
				// state.
				allowed = allowed || wire.Code == "unauthorized"
			}
			if wire.Status == 200 || !allowed {
				t.Fatalf("stale append did not reach CAS/ownership refusal: status=%d code=%s", wire.Status, wire.Code)
			}
			if mode == "intent" {
				// The producer's refused Phase-0 append rolled back and
				// released the tenant boundary: the admission fences
				// now, at the exact next slot after the advancing
				// append, and the ownership-refusal probes below run
				// against it exactly as in the other modes.
				fence()
			}
			if after := pp10DelayedState(t, fx, member.Grant); after != before {
				t.Fatalf("stale append/ack changed committed authority state: before=%+v after=%+v", before, after)
			}
			// Refreshing both CAS coordinates after an exact read-only lookup cannot
			// turn a stale ordinary operation into the current recovery owner.
			originalSlot := captured.ExpectedSlot
			captured.ExpectedSlot = owned.SlotHead + 1
			captured.ExpectedAuthorityHead = owned.AuthorityHead
			_, _, err = fx.serving.Append(fx.http.ctx, &captured)
			var api *authority.APIError
			if !errors.As(err, &api) || (api.Code != "forbidden" && api.Code != "cas_stale") {
				t.Fatalf("refreshed stale ordinary request escaped owner refusal: %v", err)
			}
			casOutcomes := pp10DelayedOperatorCAS(t, fx, captured, originalSlot, owned)
			chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := fx.operator.VerifyChain(chain, owned); err != nil {
				t.Fatal(err)
			}
			if len(chain) != int(owned.SlotHead) {
				t.Fatal("rejected stale request appended a record")
			}
			unknownBefore := pp10RefusalUnknowns(t, fx)
			replayClosedSurfaces(t, fx, surfaces)
			unknownDelta := pp10RefusalUnknowns(t, fx) - unknownBefore
			if unknownDelta != len(surfaces) {
				t.Fatal("M/I/L/A closed releases did not persist one unknown each")
			}
			fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(member.Grant), "", 503)
			final, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if final.SlotHead != owned.SlotHead || final.AuthorityHead != owned.AuthorityHead || final.ControlSlot != owned.ControlSlot || !final.RecoveryActive {
				t.Fatal("lookup/refusal changed recovery owner, generation or chain")
			}
			after := pp10DelayedState(t, fx, member.Grant)
			if after != before {
				t.Fatal("closed retries changed pending/acked/governing/revoked state")
			}
			evidence = append(evidence, map[string]any{"case": mode, "captured_kind": kind, "captured_slot": originalSlot, "refreshed_slot": captured.ExpectedSlot, "admission_slot": owned.SlotHead, "owner": id, "generation": generation, "stale_wire_status": wire.Status, "stale_wire_code": wire.Code, "refreshed_wire_code": api.Code, "operator_cas_outcomes": casOutcomes, "before": before, "after": after, "unknown_delta": unknownDelta})
		})
	}
	if t.Failed() {
		return "FAILED: see preserved boundary subcase output"
	}
	if r != nil {
		drillWriteDecisionReceipt(t, r, "Q-28", map[string]any{"cases": evidence})
	} else {
		t.Logf("PP10_DELAYED_APPEND %s", mustPP10JSON(t, evidence))
	}
	return "four real producer requests parked before AC dispatch; the intent case is refused before admission while the resolution, forwarding and cancel cases linearize after admission; stale and refreshed-CAS retries refused without append/ack/authority-row mutation; exact owner/generation and all four durable closed projections verified"
}

func TestPP10DelayedAppendLocal(t *testing.T) { pp10DelayedAppendRow(t, nil) }
