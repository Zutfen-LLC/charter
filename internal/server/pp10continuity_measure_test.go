//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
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
	chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || len(chain) == 0 {
		t.Fatalf("measurement chain fetch failed: records=%d err=%v", len(chain), err)
	}
	chainHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("measurement chain head: %v", err)
	}
	const chainN = 100
	start = time.Now()
	for i := 0; i < chainN; i++ {
		current, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if err != nil {
			t.Fatalf("measurement chain fetch: %v", err)
		}
		if err := fx.serving.VerifyChain(current, chainHead); err != nil {
			t.Fatalf("measurement full-chain verification: %v", err)
		}
	}
	chainTotal := time.Since(start)
	const digestN = 100
	start = time.Now()
	for i := 0; i < digestN; i++ {
		if _, err := records.GoverningDigest(fx.http.ctx, fx.http.records, fx.http.e.tenant); err != nil {
			t.Fatalf("measurement governing digest: %v", err)
		}
	}
	digestTotal := time.Since(start)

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
		"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
		"scale": map[string]any{
			"authority_chain_records":     len(chain),
			"full_chain_verifications":    chainN,
			"governing_digest_recomputes": digestN,
			"gated_releases":              gatedN,
			"head_calls":                  headN,
		},
		"E-3": map[string]any{
			"gated_release_mean_ms":           float64(gatedTotal.Microseconds()) / float64(gatedN) / 1000,
			"full_chain_fetch_verify_mean_ms": float64(chainTotal.Microseconds()) / float64(chainN) / 1000,
			"governing_digest_mean_ms":        float64(digestTotal.Microseconds()) / float64(digestN) / 1000,
			"note":                            "complete in-process gated release path (AC over Unix socket), plus separately measured full-chain fetch/signature verification and governing digest; component numbers are not summed into request latency",
		},
		"E-5": map[string]any{
			"head_challenge_mean_ms": float64(headTotal.Microseconds()) / float64(headN) / 1000,
			"note":                   "Head challenge-only response cost, separately measured at the actual chain length",
		},
		"E-7": map[string]any{
			"positive_drain_latency_ms": nil,
			"note":                      "not measured by the in-process harness; partition first-refusal is not positive drain latency",
		},
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PP10_CONTINUITY_MEASUREMENTS %s", out)
	dest := os.Getenv("PP10_CONTINUITY_MEASUREMENTS")
	if dest == "" {
		// The MEASURE drill row names the private evidence path; a local
		// tagged-suite run has no controller-provided custody target, and the
		// reviewed row-selection completeness guard refuses skipped rows in a
		// real drill run.
		t.Skip("PP10_CONTINUITY_MEASUREMENTS evidence path not provided (drill-controlled MEASURE row writes it)")
	}
	file, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(append(out, '\n')); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
