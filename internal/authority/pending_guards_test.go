// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	"errors"
	"testing"
)

// Coverage of the record-level pending request and clear payload guards.
func TestF04PendingPayloadAndClearReasonGuards(t *testing.T) {
	_, _, op, _, _ := startAC(t, t.TempDir())
	ctx := context.Background()
	tenant := "f04-pending-guards"
	binding := &AdmissionBinding{Kind: "recovery", ID: "r", Generation: 1}
	request := AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2, Admission: binding, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1})}
	invalid := FencePendingPayload{ControlClass: "recovery", OpID: "r", Generation: 1, Request: request}
	invalid.Request.Kind = KindLineageFence
	_, _, err := op.Append(ctx, &AppendRequest{Kind: KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: mustJSON(t, invalid)})
	var api *APIError
	if !errors.As(err, &api) || api.Code != "illegal" {
		t.Fatalf("mismatched pending request: %v", err)
	}
	appendPendingFixture(t, op, &request)
	clear := FencePendingClearPayload{ControlClass: "recovery", OpID: "r", Generation: 1}
	clearRequest := &AppendRequest{Kind: KindFencePendingClear, TenantID: tenant, ExpectedSlot: 2, Admission: binding, Payload: mustJSON(t, clear)}
	_, _, err = op.Append(ctx, clearRequest)
	if !errors.As(err, &api) || api.Code != "cas_stale" {
		t.Fatalf("empty clear reason: %v", err)
	}
	clear.Reason = "abandoned"
	clearRequest.Payload = mustJSON(t, clear)
	if _, _, err = op.Append(ctx, clearRequest); err != nil {
		t.Fatalf("valid clear: %v", err)
	}
}
