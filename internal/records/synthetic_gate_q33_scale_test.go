// SPDX-License-Identifier: Apache-2.0
package records

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

// q33ScaleChain builds a synthetic authenticated-shape chain: recoveries with
// one prepare/progress each, their attestation and completion, filler
// records, and one final committed bridge attestation whose provenance
// bridges every earlier completion. The want/got maps mirror the C8 ledger
// inputs: every completion tuple, with only the final anchor's receipt
// committed locally.
func q33ScaleChain(t *testing.T, fillers int) ([]authority.Record, map[uint64]*completionWantTuple, map[uint64]authority.Digest) {
	t.Helper()
	marshal := func(v any) json.RawMessage {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	digestOf := func(b []byte) authority.Digest { return authority.Digest(sha256.Sum256(b)) }
	q33CommonPost := digestOf([]byte("common-exact-post-state"))
	var chain []authority.Record
	want := map[uint64]*completionWantTuple{}
	slot := uint64(1)
	position := uint64(1)
	recoveries := fillers / 200
	if recoveries < 2 {
		recoveries = 2
	}
	type entry struct {
		kind   string
		pos    uint64
		digest authority.Digest
	}
	var entries []entry
	fillerBudget := fillers
	perRecoveryFiller := 0
	if recoveries > 0 {
		perRecoveryFiller = fillerBudget / recoveries
	}
	for i := 0; i < recoveries; i++ {
		rid := "scale-recovery-" + itoa(i)
		gen := uint64(i + 1)
		stepID := rid + "-step"
		prep := authority.ReplayPreparePayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid, StepID: stepID, StepIndex: 0, Operation: "no_op", BeforeDigest: digestOf([]byte("before-" + rid)), AfterDigest: digestOf([]byte("after-" + rid))}
		prepDigest := digestOf([]byte("prep-" + rid))
		progress := authority.ReplayProgressPayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid, StepID: stepID, PrepareDigest: prepDigest, AfterDigest: prep.AfterDigest}
		progress.ReceiptDigest = digestOf(append(append([]byte(nil), prepDigest[:]...), prep.AfterDigest[:]...))
		att := authority.RecoveryAttestationPayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid, PostRecoveryDigest: q33CommonPost}
		chain = append(chain,
			authority.Record{Slot: slot, Kind: authority.KindReplayPrepare, Digest: prepDigest, Payload: marshal(prep)},
			authority.Record{Slot: slot + 1, Kind: authority.KindReplayProgress, Digest: digestOf([]byte("progress-" + rid)), Payload: marshal(progress)},
		)
		slot += 2
		for f := 0; f < perRecoveryFiller; f++ {
			chain = append(chain, authority.Record{Slot: slot, Kind: authority.KindIntent, Digest: digestOf([]byte("filler-" + itoa(int(slot)))), Payload: json.RawMessage(`{}`)})
			slot++
		}
		attDigest := digestOf([]byte("att-" + rid))
		completion := authority.RecoveryCompletePayload{RecoveryID: rid, FenceID: "f-" + rid, Generation: gen, AttestationPosition: position, AttestationDigest: attDigest, ReceiptDigest: digestOf([]byte("receipt-" + rid)), NewRoot: digestOf([]byte("root-" + rid)), CompletionID: "c-" + rid, AuditID: itoa(1000 + i), ImageGeneration: "g-" + rid}
		chain = append(chain,
			authority.Record{Slot: slot, Kind: authority.KindRecoveryAttestation, Position: position, Digest: attDigest, Payload: marshal(att)},
			authority.Record{Slot: slot + 1, Kind: authority.KindRecoveryComplete, Digest: digestOf([]byte("complete-" + rid)), Payload: marshal(completion)},
		)
		want[position] = &completionWantTuple{attest: attDigest, payload: completion}
		entries = append(entries, entry{kind: "earlier", pos: position, digest: attDigest})
		slot += 2
		position++
	}
	// The final committed bridge anchor: one attestation whose provenance
	// bridges every earlier completion (multi-anchor supersession shape).
	anchorRID := "scale-anchor"
	anchorPrep := authority.ReplayPreparePayload{RecoveryID: anchorRID, Generation: 1, FenceID: "f-anchor", StepID: "anchor-step", StepIndex: 0, Operation: "no_op", BeforeDigest: digestOf([]byte("anchor-before")), AfterDigest: digestOf([]byte("anchor-after"))}
	anchorPrepDigest := digestOf([]byte("anchor-prep"))
	anchorProgress := authority.ReplayProgressPayload{RecoveryID: anchorRID, Generation: 1, FenceID: "f-anchor", StepID: "anchor-step", PrepareDigest: anchorPrepDigest, AfterDigest: anchorPrep.AfterDigest}
	anchorProgress.ReceiptDigest = digestOf(append(append([]byte(nil), anchorPrepDigest[:]...), anchorPrep.AfterDigest[:]...))
	chain = append(chain,
		authority.Record{Slot: slot, Kind: authority.KindReplayPrepare, Digest: anchorPrepDigest, Payload: marshal(anchorPrep)},
		authority.Record{Slot: slot + 1, Kind: authority.KindReplayProgress, Digest: digestOf([]byte("anchor-progress")), Payload: marshal(anchorProgress)},
	)
	slot += 2
	var bridgeEntries []authority.HistoricalCompletionBridgeEntry
	for _, e := range entries {
		rid := want[e.pos].payload.RecoveryID
		replayDigest, err := authority.HistoricalReplayDigest(chain, rid, e.pos)
		if err != nil {
			t.Fatal(err)
		}
		bridgeEntries = append(bridgeEntries, authority.HistoricalCompletionBridgeEntry{
			RecoveryID: rid, FenceID: want[e.pos].payload.FenceID,
			AttestationPosition: e.pos, AttestationDigest: e.digest,
			CompletionSlot:      0, // bound from the chain below
			CompletionReceipt:   want[e.pos].payload.ReceiptDigest,
			CompletionRoot:      want[e.pos].payload.NewRoot,
			ReplayHistoryDigest: replayDigest,
			PostRecoveryDigest:  q33CommonPost,
		})
	}
	// Bind each entry's completion slot/digest from the chain (lookup by payload identity).
	completionsByRecovery := map[string]authority.Record{}
	for i := range chain {
		if chain[i].Kind != authority.KindRecoveryComplete {
			continue
		}
		var p authority.RecoveryCompletePayload
		if json.Unmarshal(chain[i].Payload, &p) == nil {
			completionsByRecovery[p.RecoveryID] = chain[i]
		}
	}
	for i := range bridgeEntries {
		rid := bridgeEntries[i].RecoveryID
		completionRecord := completionsByRecovery[rid]
		bridgeEntries[i].CompletionSlot = completionRecord.Slot
		bridgeEntries[i].CompletionDigest = completionRecord.Digest
	}
	anchorAtt := authority.RecoveryAttestationPayload{RecoveryID: anchorRID, Generation: 1, FenceID: "f-anchor", PostRecoveryDigest: q33CommonPost, CompletionProvenance: marshal(authority.HistoricalCompletionBridge{Version: "pp10-historical-completion-bridge-v1", CurrentProjectedDigest: q33CommonPost, Completions: bridgeEntries})}
	anchorAttDigest := digestOf([]byte("anchor-att"))
	anchorCompletion := authority.RecoveryCompletePayload{RecoveryID: anchorRID, FenceID: "f-anchor", Generation: 1, AttestationPosition: position, AttestationDigest: anchorAttDigest, ReceiptDigest: digestOf([]byte("anchor-receipt")), NewRoot: digestOf([]byte("anchor-root")), CompletionID: "c-anchor", AuditID: "9999", ImageGeneration: "g-anchor"}
	chain = append(chain,
		authority.Record{Slot: slot, Kind: authority.KindRecoveryAttestation, Position: position, Digest: anchorAttDigest, Payload: marshal(anchorAtt)},
		authority.Record{Slot: slot + 1, Kind: authority.KindRecoveryComplete, Digest: digestOf([]byte("anchor-complete")), Payload: marshal(anchorCompletion)},
	)
	want[position] = &completionWantTuple{attest: anchorAttDigest, payload: anchorCompletion}
	got := map[uint64]authority.Digest{position: anchorAttDigest}
	return chain, want, got
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

// TestVerifiedHistoricalBridgePositionsScalesNearLinearly pins the C8
// bridge-crediting traversal complexity: an 8x larger chain history must not
// cost more than a small multiple of the linear growth (a per-entry chain
// rescan would grow quadratically). Min-of-three timings keep the ratio
// robust against scheduling noise.
func TestVerifiedHistoricalBridgePositionsScalesNearLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("scaling ratio check is a long-history control")
	}
	run := func(fillers int) time.Duration {
		chain, want, got := q33ScaleChain(t, fillers)
		best := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			start := time.Now()
			bridged, err := verifiedHistoricalBridgePositions(chain, want, got)
			if err != nil {
				t.Fatal(err)
			}
			for pos := range want {
				if _, ok := got[pos]; ok {
					continue
				}
				if !bridged[pos] {
					t.Fatalf("absent receipt at position %d was not bridged", pos)
				}
			}
			if elapsed := time.Since(start); elapsed < best {
				best = elapsed
			}
		}
		return best
	}
	small := run(1600)
	large := run(12800)
	ratio := float64(large) / float64(small)
	if ratio > 24 {
		t.Fatalf("bridge crediting grew super-linearly: 8x chain took %.1fx (small=%s large=%s)", ratio, small, large)
	}
	t.Logf("8x chain history cost %.1fx (small=%s large=%s)", ratio, small, large)
}
