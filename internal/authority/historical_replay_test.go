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
		if err != nil { t.Fatal(err) }
		return raw
	}
	prep := ReplayPreparePayload{RecoveryID:"r", Generation:1, FenceID:"f", StepID:"step", StepIndex:0, Operation:"no_op", BeforeDigest:Digest{4}, AfterDigest:Digest{5}}
	prepDigest := Digest{1}
	progress := ReplayProgressPayload{RecoveryID:"r", Generation:1, FenceID:"f", StepID:"step", PrepareDigest:prepDigest, AfterDigest:prep.AfterDigest}
	progress.ReceiptDigest = Digest(sha256.Sum256(append(append([]byte(nil), prepDigest[:]...), prep.AfterDigest[:]...)))
	att := RecoveryAttestationPayload{RecoveryID:"r", Generation:1, FenceID:"f"}
	chain := []Record{
		{Slot:11, Kind:KindReplayPrepare, Digest:prepDigest, Payload:marshal(prep)},
		{Slot:12, Kind:KindReplayProgress, Digest:Digest{2}, Payload:marshal(progress)},
		{Slot:13, Kind:KindRecoveryAttestation, Position:7, Digest:Digest{3}, Payload:marshal(att)},
	}
	material := append(append([]byte(nil), chain[0].Digest[:]...), chain[1].Digest[:]...)
	want := Digest(sha256.Sum256(material))
	if got, err := HistoricalReplayDigest(chain,"r",7); err != nil || got != want {
		t.Fatalf("non-positioned control history must bind both slots: got=%s want=%s err=%v",got,want,err)
	}
	if got, err := HistoricalReplayDigest(chain[2:],"r",7); err != nil || got != Digest(sha256.Sum256(nil)) {
		t.Fatalf("genuinely empty prior replay history: got=%s err=%v",got,err)
	}
	for _, field := range []string{"slot-order","position-substitution","duplicate-prepare","missing-progress","progress-before-prepare","receipt","generation","fence","target-prepare","index","predecessor","attestation-owner"} {
		t.Run(field,func(t *testing.T) {
			bad := append([]Record(nil),chain...)
			p,g,a := prep,progress,att
			switch field {
			case "slot-order": bad[1].Slot=bad[0].Slot
			case "position-substitution": bad[0].Position=7
			case "duplicate-prepare": bad=append([]Record{chain[0],chain[0]},chain[1:]...); bad[1].Slot=12; bad[2].Slot=13; bad[3].Slot=14
			case "missing-progress": bad=[]Record{chain[0],chain[2]}
			case "progress-before-prepare": bad=[]Record{chain[1],chain[0],chain[2]}; bad[0].Slot=10
			case "receipt": g.ReceiptDigest=Digest{9}
			case "generation": g.Generation++
			case "fence": g.FenceID="other"
			case "target-prepare": g.PrepareDigest=Digest{9}
			case "index": p.StepIndex=1
			case "predecessor": p.Predecessor="absent"
			case "attestation-owner": a.RecoveryID="other"
			}
			for i := range bad {
				switch bad[i].Kind {
				case KindReplayPrepare: bad[i].Payload=marshal(p)
				case KindReplayProgress: bad[i].Payload=marshal(g)
				case KindRecoveryAttestation: bad[i].Payload=marshal(a)
				}
			}
			if _,err := HistoricalReplayDigest(bad,"r",7); err==nil { t.Fatalf("%s tamper accepted",field) }
		})
	}
}
