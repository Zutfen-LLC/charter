//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-30 stale-image refusal regressions (physical-a9c0d2a-spec.json finding).
// The physical row's stale-lookup assertion previously accepted any
// non-nil error; these regressions pin the discriminating semantics: only
// the exact "historical completion cannot prove current acknowledged image"
// refusal satisfies the assertion, while transport failures, unrelated
// authorization failures, malformed responses and other erroneous outcomes
// are rejected at the same call site and seam.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10StaleImageRefusalClassification(t *testing.T) {
	accepted := []error{errors.New(pp10StaleImageRefusal)}
	rejected := []struct {
		name string
		err  error
	}{
		{"nil error", nil},
		{"transport connection refused", errors.New(`Post "http://ac/chain": connection refused`)},
		{"transport client timeout", errors.New(`Get "http://ac/head": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`)},
		{"transport unexpected EOF", io.ErrUnexpectedEOF},
		{"nonce replay rejection", &authority.APIError{Code: "unauthorized", Detail: "nonce already consumed"}},
		{"authorization failure", &authority.APIError{Code: "unauthorized", Detail: "operator proof rejected"}},
		{"authorization forbidden", &authority.APIError{Code: "forbidden", Detail: "genesis mismatch"}},
		{"malformed response body", errors.New("invalid character 'o' in literal null (expecting 'u')")},
		{"truncated response body", errors.New("unexpected end of JSON input")},
		{"status-code fallback", errors.New("authority: AC returned 401")},
		{"active control owner refusal", errors.New("historical completion cannot bypass an active control owner")},
		{"completion binding mismatch", errors.New("historical completion binding mismatch")},
		{"fence binding mismatch", errors.New("completion does not bind its authenticated fence")},
		{"receipt tuple mismatch", errors.New("historical completion receipt tuple mismatch")},
		{"audit missing", errors.New("historical completion audit missing or mismatched")},
		{"positioned record absent", errors.New("current positioned record absent from verified history")},
		{"governing rows mismatch", errors.New("historical completion current governing rows mismatch")},
		{"trailing-space near miss", errors.New(pp10StaleImageRefusal + " ")},
		{"prefixed near miss", errors.New("x" + pp10StaleImageRefusal)},
		{"capitalized near miss", errors.New("Historical completion cannot prove current acknowledged image")},
		{"wrapped refusal", fmt.Errorf("complete: %w", errors.New(pp10StaleImageRefusal))},
	}
	for _, err := range accepted {
		if !pp10IsStaleImageRefusal(err) {
			t.Fatalf("intended stale-image refusal was rejected: %v", err)
		}
	}
	for _, reject := range rejected {
		if pp10IsStaleImageRefusal(reject.err) {
			t.Fatalf("non-refusal error %q was classified as the stale-image refusal: %v", reject.name, reject.err)
		}
	}
}

// pp10ChainFailure is the Q-30 held chain-read seam with an injected
// first-response failure: "transport" aborts the request, "unauthorized"
// returns a real AC 401 error body, and "malformed" returns a 200 whose
// body is not valid JSON. Only the first /chain response fails; every later
// request passes through, so the fixture underneath stays healthy.
type pp10ChainFailure struct {
	base    http.RoundTripper
	once    sync.Once
	arrived chan struct{}
	mode    string
}

func (f *pp10ChainFailure) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/chain" {
		return f.base.RoundTrip(request)
	}
	fail := false
	f.once.Do(func() {
		fail = true
		close(f.arrived)
	})
	if !fail {
		return f.base.RoundTrip(request)
	}
	switch f.mode {
	case "transport":
		return nil, errors.New("connection refused: injected transport failure at Q-30 held chain read")
	case "unauthorized":
		body := `{"code":"unauthorized","detail":"operator proof rejected"}`
		return &http.Response{
			StatusCode:    http.StatusUnauthorized,
			Status:        "401 Unauthorized",
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       request,
		}, nil
	default:
		body := `not-json{`
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       request,
		}, nil
	}
}

// pp10Q30StaleLookupControl drives the physical row's exact stale-lookup
// call shape: the recovery Service.Complete retry issued at the held chain
// read while a real A+1 approval and A+2 guarded re-enable advance the
// frontier. The injected seam failure replaces the intended refusal, and
// the control requires (a) the captured error is exactly the injected
// failure class, (b) the row's discriminating predicate rejects it, and
// (c) a fresh lookup with the seam removed still succeeds — so only the
// injected failure distinguishes the captured error from a healthy retry.
func pp10Q30StaleLookupControl(t *testing.T, mode, classMarker string) {
	t.Helper()
	r := newPP10NativeDrillRig(t)
	fx := newPP10DrillFixture(t, r, r.lineage)
	target, disabledEpoch := pp10Q30PrepareDisabledUser(t, fx)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	pp10CompleteEmptyRecovery(t, fx, svc, id, generation, &barrier)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	completed, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || completed.ControlSlot.Kind != "" || completed.CompletionCount != 1 {
		t.Fatalf("%s control: durable completion state incorrect: %v", mode, err)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)

	seam := &pp10ChainFailure{base: r.transport, arrived: make(chan struct{}), mode: mode}
	lookupClient := pp10NewOperatorClient(r, fx, seam)
	lookupSvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	lookupSvc.AC = lookupClient
	lookupDone := make(chan error, 1)
	lookupCtx, cancelLookup := context.WithTimeout(fx.http.ctx, 30*time.Second)
	lookupJoined := false
	t.Cleanup(func() {
		cancelLookup()
		if !lookupJoined {
			select {
			case <-lookupDone:
			case <-time.After(5 * time.Second):
				t.Errorf("%s control: Q-30 exact lookup worker cleanup did not join", mode)
			}
		}
	})
	go func() { lookupDone <- lookupSvc.Complete(lookupCtx, fx.http.e.tenant, id, generation) }()
	select {
	case <-seam.arrived:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s control: Q-30 exact completion lookup did not reach chain read", mode)
	}
	pp10Q30AdvanceFrontier(t, fx, target, completed)
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	var lookupErr error
	select {
	case lookupErr = <-lookupDone:
		lookupJoined = true
	case <-time.After(10 * time.Second):
		t.Fatalf("%s control: Q-30 exact lookup did not finish after release", mode)
	}
	if lookupErr == nil {
		t.Fatalf("%s control: Q-30 stale lookup unexpectedly succeeded", mode)
	}
	// The corrected row assertion (pp10RequireStaleImageRefusal) fails
	// exactly when this predicate is false, so this is the assertion the
	// physical row now applies to the captured error.
	if pp10IsStaleImageRefusal(lookupErr) {
		t.Fatalf("%s control: injected failure satisfied the Q-30 stale-image refusal assertion: %v", mode, lookupErr)
	}
	if !strings.Contains(lookupErr.Error(), classMarker) {
		t.Fatalf("%s control: captured error is not the injected failure class: %v", mode, lookupErr)
	}
	// Remove the seam and prove the fixture underneath was healthy: the
	// fresh exact lookup must succeed exactly as the row requires after
	// the intended refusal.
	fx.operatorTransport.Use(r.transport)
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatalf("%s control: Q-30 exact completion lookup after seam removal: %v", mode, err)
	}
}

func TestPP10Q30StaleLookupRejectsTransportFailureNative(t *testing.T) {
	pp10Q30StaleLookupControl(t, "transport", "connection refused")
}

func TestPP10Q30StaleLookupRejectsAuthorizationFailureNative(t *testing.T) {
	pp10Q30StaleLookupControl(t, "unauthorized", "authority: unauthorized")
}

func TestPP10Q30StaleLookupRejectsMalformedResponseNative(t *testing.T) {
	pp10Q30StaleLookupControl(t, "malformed", "invalid character")
}
