// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
)

func TestHistoricalReplayDigestUsesControlSlots(t *testing.T) {
	marshal := func(value any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	prep := ReplayPreparePayload{RecoveryID: "r", Generation: 1, FenceID: "f", StepID: "step", StepIndex: 0, Operation: "no_op", BeforeDigest: Digest{4}, AfterDigest: Digest{5}}
	prepDigest := Digest{1}
	progress := ReplayProgressPayload{RecoveryID: "r", Generation: 1, FenceID: "f", StepID: "step", PrepareDigest: prepDigest, AfterDigest: prep.AfterDigest}
	progress.ReceiptDigest = Digest(sha256.Sum256(append(append([]byte(nil), prepDigest[:]...), prep.AfterDigest[:]...)))
	att := RecoveryAttestationPayload{RecoveryID: "r", Generation: 1, FenceID: "f"}
	chain := []Record{
		{Slot: 11, Kind: KindReplayPrepare, Digest: prepDigest, Payload: marshal(prep)},
		{Slot: 12, Kind: KindReplayProgress, Digest: Digest{2}, Payload: marshal(progress)},
		{Slot: 13, Kind: KindRecoveryAttestation, Position: 7, Digest: Digest{3}, Payload: marshal(att)},
	}
	material := append(append([]byte(nil), chain[0].Digest[:]...), chain[1].Digest[:]...)
	want := Digest(sha256.Sum256(material))
	if got, err := HistoricalReplayDigest(chain, "r", 7); err != nil || got != want {
		t.Fatalf("non-positioned control history must bind both slots: got=%s want=%s err=%v", got, want, err)
	}
	if got, err := HistoricalReplayDigest(chain[2:], "r", 7); err != nil || got != Digest(sha256.Sum256(nil)) {
		t.Fatalf("genuinely empty prior replay history: got=%s err=%v", got, err)
	}
	for _, field := range []string{"slot-order", "position-substitution", "duplicate-prepare", "missing-progress", "progress-before-prepare", "receipt", "generation", "fence", "target-prepare", "index", "predecessor", "attestation-owner"} {
		t.Run(field, func(t *testing.T) {
			bad := append([]Record(nil), chain...)
			p, g, a := prep, progress, att
			switch field {
			case "slot-order":
				bad[1].Slot = bad[0].Slot
			case "position-substitution":
				bad[0].Position = 7
			case "duplicate-prepare":
				bad = append([]Record{chain[0], chain[0]}, chain[1:]...)
				bad[1].Slot = 12
				bad[2].Slot = 13
				bad[3].Slot = 14
			case "missing-progress":
				bad = []Record{chain[0], chain[2]}
			case "progress-before-prepare":
				bad = []Record{chain[1], chain[0], chain[2]}
				bad[0].Slot = 10
			case "receipt":
				g.ReceiptDigest = Digest{9}
			case "generation":
				g.Generation++
			case "fence":
				g.FenceID = "other"
			case "target-prepare":
				g.PrepareDigest = Digest{9}
			case "index":
				p.StepIndex = 1
			case "predecessor":
				p.Predecessor = "absent"
			case "attestation-owner":
				a.RecoveryID = "other"
			}
			for i := range bad {
				switch bad[i].Kind {
				case KindReplayPrepare:
					bad[i].Payload = marshal(p)
				case KindReplayProgress:
					bad[i].Payload = marshal(g)
				case KindRecoveryAttestation:
					bad[i].Payload = marshal(a)
				}
			}
			if _, err := HistoricalReplayDigest(bad, "r", 7); err == nil {
				t.Fatalf("%s tamper accepted", field)
			}
		})
	}
}

func TestHistoricalReplayDigestsEquivalence(t *testing.T) {
	marshal := func(value any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	digestOf := func(b []byte) Digest { return Digest(sha256.Sum256(b)) }
	// Three sequential recoveries with varying step counts, plus filler
	// records, exercise the one-pass traversal against the per-recovery
	// verifier.
	mkRecovery := func(rid string, gen uint64, steps int, baseSlot uint64, basePosition uint64) []Record {
		var out []Record
		predecessor := ""
		for i := 0; i < steps; i++ {
			stepID := rid + "-step-" + string(rune('a'+i))
			prep := ReplayPreparePayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid, StepID: stepID, StepIndex: uint64(i), Predecessor: predecessor, Operation: "no_op", BeforeDigest: Digest{byte(i + 1)}, AfterDigest: Digest{byte(i + 17)}}
			prepDigest := digestOf([]byte(stepID))
			progress := ReplayProgressPayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid, StepID: stepID, PrepareDigest: prepDigest, AfterDigest: prep.AfterDigest}
			progress.ReceiptDigest = digestOf(append(append([]byte(nil), prepDigest[:]...), prep.AfterDigest[:]...))
			out = append(out, Record{Slot: baseSlot + uint64(2*i), Kind: KindReplayPrepare, Digest: prepDigest, Payload: marshal(prep)})
			out = append(out, Record{Slot: baseSlot + uint64(2*i+1), Kind: KindReplayProgress, Digest: digestOf([]byte("progress-" + stepID)), Payload: marshal(progress)})
			predecessor = stepID
		}
		att := RecoveryAttestationPayload{RecoveryID: rid, Generation: gen, FenceID: "f-" + rid}
		out = append(out, Record{Slot: baseSlot + uint64(2*steps), Kind: KindRecoveryAttestation, Position: basePosition, Digest: digestOf([]byte("att-" + rid)), Payload: marshal(att)})
		return out
	}
	var chain []Record
	slot := uint64(10)
	position := uint64(5)
	positions := map[string]uint64{}
	for _, spec := range []struct {
		rid   string
		gen   uint64
		steps int
	}{
		{"r1", 1, 1}, {"r2", 2, 3}, {"r3", 1, 0},
	} {
		records := mkRecovery(spec.rid, spec.gen, spec.steps, slot, position)
		chain = append(chain, records...)
		slot += uint64(2*spec.steps + 2)
		position++
		positions[spec.rid] = position - 1
	}
	all := map[string]bool{}
	for rid := range positions {
		all[rid] = true
	}
	got, err := HistoricalReplayDigestsFor(chain, all)
	if err != nil {
		t.Fatalf("one-pass traversal failed: %v", err)
	}
	if len(got) != len(positions) {
		t.Fatalf("one-pass digests for %d attestations, want %d", len(got), len(positions))
	}
	for rid, pos := range positions {
		want, err := HistoricalReplayDigest(chain, rid, pos)
		if err != nil {
			t.Fatalf("per-recovery verifier failed for %s: %v", rid, err)
		}
		if got[pos] != want {
			t.Fatalf("one-pass digest mismatch for %s at position %d", rid, pos)
		}
	}
	// Every per-recovery tamper control must also fail the one-pass form.
	for _, field := range []string{"slot-order", "duplicate-prepare", "missing-progress", "progress-before-prepare", "receipt", "generation", "fence", "index", "predecessor", "attestation-owner", "duplicate-attestation"} {
		t.Run(field, func(t *testing.T) {
			bad := append([]Record(nil), chain...)
			switch field {
			case "slot-order":
				bad[1].Slot = bad[0].Slot
			case "duplicate-prepare":
				bad = append([]Record{bad[0], bad[0]}, bad[1:]...)
				renumberSlots(bad)
			case "missing-progress":
				bad = append(bad[:1:1], bad[2:]...)
			case "progress-before-prepare":
				bad = append([]Record{bad[1], bad[0]}, bad[2:]...)
				renumberSlots(bad)
			case "receipt":
				mutateProgress(t, bad, "r2", func(p *ReplayProgressPayload) { p.ReceiptDigest = Digest{9} })
			case "generation":
				mutateProgress(t, bad, "r2", func(p *ReplayProgressPayload) { p.Generation++ })
			case "fence":
				mutatePrepare(t, bad, "r2", func(p *ReplayPreparePayload) { p.FenceID = "other" })
			case "index":
				mutatePrepare(t, bad, "r2", func(p *ReplayPreparePayload) { p.StepIndex = 9 })
			case "predecessor":
				mutatePrepare(t, bad, "r2", func(p *ReplayPreparePayload) { p.Predecessor = "absent" })
			case "attestation-owner":
				mutateAttestation(t, bad, "r2", func(p *RecoveryAttestationPayload) { p.FenceID = "other" })
			case "duplicate-attestation":
				bad = append(bad, bad[len(bad)-1])
				renumberSlots(bad)
			}
			if _, err := HistoricalReplayDigestsFor(bad, map[string]bool{"r1": true, "r2": true, "r3": true}); err == nil {
				t.Fatalf("%s tamper accepted by the one-pass verifier", field)
			}
		})
	}
}

func renumberSlots(chain []Record) {
	slot := uint64(10)
	for i := range chain {
		chain[i].Slot = slot
		slot++
	}
}

func mutateProgress(t *testing.T, chain []Record, rid string, mutate func(*ReplayProgressPayload)) {
	t.Helper()
	for i := range chain {
		if chain[i].Kind != KindReplayProgress {
			continue
		}
		var p ReplayProgressPayload
		if json.Unmarshal(chain[i].Payload, &p) != nil || p.RecoveryID != rid {
			continue
		}
		mutate(&p)
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		chain[i].Payload = raw
		return
	}
	t.Fatal("no progress record found for " + rid)
}

func mutatePrepare(t *testing.T, chain []Record, rid string, mutate func(*ReplayPreparePayload)) {
	t.Helper()
	for i := range chain {
		if chain[i].Kind != KindReplayPrepare {
			continue
		}
		var p ReplayPreparePayload
		if json.Unmarshal(chain[i].Payload, &p) != nil || p.RecoveryID != rid {
			continue
		}
		mutate(&p)
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		chain[i].Payload = raw
		return
	}
	t.Fatal("no prepare record found for " + rid)
}

func mutateAttestation(t *testing.T, chain []Record, rid string, mutate func(*RecoveryAttestationPayload)) {
	t.Helper()
	for i := range chain {
		if chain[i].Kind != KindRecoveryAttestation {
			continue
		}
		var p RecoveryAttestationPayload
		if json.Unmarshal(chain[i].Payload, &p) != nil || p.RecoveryID != rid {
			continue
		}
		mutate(&p)
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		chain[i].Payload = raw
		return
	}
	t.Fatal("no attestation record found for " + rid)
}
