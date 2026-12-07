// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

type fenceChainFake struct {
	chain     []authority.Record
	head      authority.HeadInfo
	verifyErr error
}

func (f *fenceChainFake) Append(context.Context, *authority.AppendRequest) (*authority.Record, authority.HeadInfo, error) {
	return nil, authority.HeadInfo{}, errors.New("unused")
}

func (f *fenceChainFake) Head(context.Context, string) (authority.HeadInfo, error) {
	return f.head, nil
}

func (f *fenceChainFake) Chain(context.Context, string, uint64) ([]authority.Record, error) {
	return f.chain, nil
}

func (f *fenceChainFake) VerifyChain([]authority.Record, authority.HeadInfo) error {
	return f.verifyErr
}

func pendingRecord(t *testing.T, slot uint64, tenant string, p authority.FencePendingPayload) authority.Record {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return authority.Record{Slot: slot, Kind: authority.KindFencePending, TenantID: tenant, Payload: body}
}

// TestRecordedPendingRequestBindsToP1Slot pins QUAL-5/SPEC-8: the recorded P0
// is selected at P1.Slot-1, not the first historical same-owner P0, and a
// truncated, gapped or unverifiable chain refuses.
func TestRecordedPendingRequestBindsToP1Slot(t *testing.T) {
	tenant := "reuse"
	old := pendingRecord(t, 1, tenant, authority.FencePendingPayload{ControlClass: "recovery", OpID: "reuse", Generation: 1, Request: authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2}})
	ordinary := authority.Record{Slot: 2, Kind: authority.KindIntent, TenantID: tenant}
	current := pendingRecord(t, 3, tenant, authority.FencePendingPayload{ControlClass: "recovery", OpID: "reuse", Generation: 1, Request: authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 4}})
	p1 := authority.Record{Slot: 4, Kind: authority.KindRecoveryAdmission, TenantID: tenant}
	fake := &fenceChainFake{chain: []authority.Record{old, ordinary, current, p1}, head: authority.HeadInfo{SlotHead: 4}}
	got, err := recordedPendingRequest(context.Background(), fake, tenant, "recovery", "reuse", 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ExpectedSlot != 4 {
		t.Fatalf("selected P0: %+v", got)
	}
	for _, tc := range []struct {
		name      string
		chain     []authority.Record
		head      authority.HeadInfo
		verifyErr error
	}{
		{"truncated", []authority.Record{ordinary, current, p1}, authority.HeadInfo{SlotHead: 4}, nil},
		{"gapped", []authority.Record{old, current, p1}, authority.HeadInfo{SlotHead: 4}, nil},
		{"unverifiable", []authority.Record{old, ordinary, current, p1}, authority.HeadInfo{SlotHead: 4}, errors.New("bad signature")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fenceChainFake{chain: tc.chain, head: tc.head, verifyErr: tc.verifyErr}
			if _, err := recordedPendingRequest(context.Background(), f, tenant, "recovery", "reuse", 1, 4); err == nil {
				t.Fatal("unverified chain accepted")
			}
		})
	}
}
