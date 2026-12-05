//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func TestPP10AppendOrderResolutionFirstWaitsForBothContenders(t *testing.T) {
	first := make(chan authority.Kind, 2)
	base := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		var appendRequest authority.AppendRequest
		if err := json.NewDecoder(request.Body).Decode(&appendRequest); err != nil {
			return nil, err
		}
		first <- appendRequest.Kind
		return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})
	order := &pp10AppendOrder{base: base, winner: authority.KindCancel, arrived: make(chan authority.Kind, 2), both: make(chan struct{}), winnerDone: make(chan struct{})}
	requests := []authority.Kind{authority.KindRecoveryAdmission, authority.KindCancel}
	var wg sync.WaitGroup
	wg.Add(2)
	for _, kind := range requests {
		kind := kind
		go func() {
			defer wg.Done()
			body, _ := json.Marshal(authority.AppendRequest{Kind: kind})
			request, err := http.NewRequest(http.MethodPost, "https://ac.invalid/append", bytes.NewReader(body))
			if err != nil {
				t.Error(err)
				return
			}
			response, err := order.RoundTrip(request)
			if err != nil {
				t.Errorf("%s append: %v", kind, err)
				return
			}
			_ = response.Body.Close()
		}()
	}
	joined := make(chan struct{})
	go func() { wg.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("resolution-first race did not release both parked contenders")
	}
	if got := <-first; got != authority.KindCancel {
		t.Fatalf("first authoritative append=%s, want cancel", got)
	}
	if got := <-first; got != authority.KindRecoveryAdmission {
		t.Fatalf("second authoritative append=%s, want recovery admission", got)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestLineageDrainObservationBindsSourceAndTargetSeparately(t *testing.T) {
	lineage := authority.Digest{1, 2, 3}
	receipt := pp10BarrierReceipt{
		ControlID: "handoff-17", ControlKind: "handoff", Generation: 17, Lineage: lineage,
		Database: "source_db", Schema: "public", SystemID: "source-system", ServingRole: "old-serving",
		Backends:          []pp10DrainedBackend{{PID: 42, State: "active", Outcome: "session terminated; transaction aborted"}},
		PreparedRemaining: 0, RemainingBackends: 0, ReconnectSQLState: "28000",
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := constructLineageDrainEvidence(raw, lineageDrainBinding{
		SourceSystemID: "source-system", SourceDatabase: "source_db", SourceSchema: "public",
		TargetImage: "target-system", ControlID: "handoff-17", ControlKind: "handoff", Generation: 17, Lineage: lineage,
	})
	if err != nil {
		t.Fatalf("construct verified drain proof: %v", err)
	}
	if got.SystemIdentifier != "target-system" {
		t.Fatalf("handoff target identity=%q, want target-system", got.SystemIdentifier)
	}
	var persisted struct {
		Source struct {
			SystemID string `json:"system_identifier"`
			Database string `json:"database"`
			Schema   string `json:"schema"`
		} `json:"source"`
		TargetImage string `json:"target_image"`
	}
	if err := json.Unmarshal(got.Evidence, &persisted); err != nil {
		t.Fatalf("decode handoff proof: %v", err)
	}
	if persisted.Source.SystemID != "source-system" || persisted.Source.Database != "source_db" || persisted.Source.Schema != "public" || persisted.TargetImage != "target-system" {
		t.Fatalf("source/target proof binding lost: %+v", persisted)
	}
}

func TestLineageDrainObservationRejectsUnboundProof(t *testing.T) {
	lineage := authority.Digest{1, 2, 3}
	base := pp10BarrierReceipt{
		ControlID: "handoff-17", ControlKind: "handoff", Generation: 17, Lineage: lineage,
		Database: "source_db", Schema: "public", SystemID: "source-system", ServingRole: "old-serving",
		Backends:          []pp10DrainedBackend{{PID: 42, State: "active", Outcome: "session terminated; transaction aborted"}},
		PreparedRemaining: 0, RemainingBackends: 0, ReconnectSQLState: "28000",
	}
	mutations := map[string]func(*pp10BarrierReceipt){
		"source-system":   func(r *pp10BarrierReceipt) { r.SystemID = "other-system" },
		"source-database": func(r *pp10BarrierReceipt) { r.Database = "other_db" },
		"source-schema":   func(r *pp10BarrierReceipt) { r.Schema = "other_schema" },
		"lineage":         func(r *pp10BarrierReceipt) { r.Lineage = authority.Digest{9} },
		"owner-id":        func(r *pp10BarrierReceipt) { r.ControlID = "other-owner" },
		"owner-kind":      func(r *pp10BarrierReceipt) { r.ControlKind = "recovery" },
		"generation":      func(r *pp10BarrierReceipt) { r.Generation++ },
		"inventory":       func(r *pp10BarrierReceipt) { r.RemainingBackends = 1 },
		"outcome":         func(r *pp10BarrierReceipt) { r.Backends[0].Outcome = "" },
	}
	binding := lineageDrainBinding{SourceSystemID: "source-system", SourceDatabase: "source_db", SourceSchema: "public", TargetImage: "target-system", ControlID: "handoff-17", ControlKind: "handoff", Generation: 17, Lineage: lineage}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			receipt := base
			receipt.Backends = append([]pp10DrainedBackend(nil), base.Backends...)
			mutate(&receipt)
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := constructLineageDrainEvidence(raw, binding); err == nil {
				t.Fatal("unbound or incomplete drain observation was accepted")
			}
		})
	}
	if _, err := constructLineageDrainEvidence([]byte(`{"not":"a drain proof"}`), binding); err == nil {
		t.Fatal("malformed drain observation was accepted")
	}
}
