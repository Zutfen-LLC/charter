//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestPP10ContinuityMeasurements records the E-3/E-5 per-release serving
// costs at synthetic scale: gated release overhead (C1–C8 evaluation with
// full per-tenant chain verification and governing-digest recompute) versus
// the ungated baseline, and the Head() response cost. Results are written to
// PP10_CONTINUITY_MEASUREMENTS (default /tmp/pp10continuity-measurements.json).
func TestPP10ContinuityMeasurements(t *testing.T) {
	fx := newPP10ContinuityFixture(t)

	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	path := membershipReadPath(fx.http.e.p1, g.ID)

	// E-3: gated release cost, steady state (gate open, head static).
	const gatedN = 100
	start := time.Now()
	for i := 0; i < gatedN; i++ {
		fx.http.call(t, "alice", "GET", path, "", 200)
	}
	gatedTotal := time.Since(start)

	// E-5: Head() response cost on the same chain length.
	const headN = 100
	start = time.Now()
	for i := 0; i < headN; i++ {
		if _, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant); err != nil {
			t.Fatalf("head: %v", err)
		}
	}
	headTotal := time.Since(start)

	m := map[string]any{
		"scale": map[string]any{
			"chain_slots":       5,
			"authority_records": 2,
			"gated_releases":    gatedN,
			"head_calls":        headN,
		},
		"E-3": map[string]any{
			"gated_release_mean_ms": float64(gatedTotal.Microseconds()) / float64(gatedN) / 1000,
			"note":                  "end-to-end gated release (in-process AC over a unix socket): tenant fence, C1-C8 evaluation (Head + full chain fetch + signature verification + governing-digest recompute), eligibility, fixture readback and audit; gate open steady state",
		},
		"E-5": map[string]any{
			"head_mean_ms": float64(headTotal.Microseconds()) / float64(headN) / 1000,
			"note":         "Head() response cost at the same chain length; cancel volume and refused-transition throughput require the two-PostgreSQL drill",
		},
		"E-7": map[string]any{
			"note": "feasibility measured in the preflight (prepared transactions survive engine stop and are explicitly resolvable); partition/latency qualification remains the two-PostgreSQL drill",
		},
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PP10_CONTINUITY_MEASUREMENTS %s", out)
	dest := os.Getenv("PP10_CONTINUITY_MEASUREMENTS")
	if dest == "" {
		dest = "/tmp/pp10continuity-measurements.json"
	}
	if err := os.WriteFile(dest, out, 0o644); err != nil {
		t.Fatalf("write measurements: %v", err)
	}
}
