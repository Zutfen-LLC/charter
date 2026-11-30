//go:build pp09feas

package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"sort"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// Fixture kinds (reported verbatim in results; never conflated):
//
//	complete: genuine signed v1 chain, events seq 0 (turn_received) and seq 1
//	          (turn_interrupted terminal) with exact-version event bodies and
//	          predecessor binding; verifies through the production turnFrom and
//	          discoverRecovery. 4 physical refs/turn (2 markers + 2 bodies). It
//	          has NO attachment/source objects (the nominal 27 refs/turn path).
//	admission-only: genuine signed seq-0 marker whose event-0 body is NOT
//	          materialised. Exercises the census only.
//	filler:   unsigned physical versions under data/objects/ (never read).
func pp09Signer() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("synthetic recovery test key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

type pp09Writer interface {
	Create(context.Context, string, []byte, time.Time) (string, error)
	Read(context.Context, string, string) (s3transport.Version, error)
}

func pp09Digest(tenant, project, turn string) string {
	d, _ := admissionDigest(Admission{TenantID: tenant, ProjectID: project, CustodianID: "custodian", IdempotencyKey: turn})
	return d
}

func pp09Event0(tenant, project, turn string) (Event, []byte, string, error) {
	e := Event{"schema_version": "1.0.0", "tenant_id": tenant, "project_id": project, "matter_id": "matter", "turn_id": turn, "seq": 0, "type": "turn_received", "actor": map[string]any{"kind": "user", "id": "custodian"}, "payload": map[string]any{"custodian_id": "custodian", "input_summary": "synthetic"}, "prev_hash": nil, "recorded_at": "2020-01-01T00:00:00.000Z"}
	if err := Seal(e); err != nil {
		return nil, nil, "", err
	}
	data, err := checkedBody(e)
	return e, data, str(e, "event_hash"), err
}

// seedTurn writes one synthetic retained turn through exact-version receipts.
// complete=false writes only the admission marker (admission-only).
func (b *RetentionBackend) seedTurn(ctx context.Context, w pp09Writer, tenant, project, turn string, complete bool, until time.Time) (VersionRef, error) {
	key := pp09Signer()
	_, data0, h0, err := pp09Event0(tenant, project, turn)
	if err != nil {
		return VersionRef{}, err
	}
	ek := b.eventKey(tenant, turn, h0)
	slot := b.prefix + tenant + "/admissions/" + pp09Digest(tenant, project, turn)
	var rec retainedObjectReceipt
	if complete {
		ver, err := w.Create(ctx, ek, data0, until)
		if err != nil {
			return VersionRef{}, err
		}
		v, err := w.Read(ctx, ek, ver)
		if err != nil {
			return VersionRef{}, err
		}
		rec = b.receiptFor(tenant, ek, h0, h0, 0, v)
	} else {
		rec = retainedObjectReceipt{Deployment: b.deployment, Tenant: tenant, EvidenceID: h0, Bucket: b.bucket, Key: ek, Version: "pp09-unmaterialised", SHA256: SHA256(data0), Length: uint64(len(data0)), Mode: "COMPLIANCE", RetainUntil: until.UTC().Format(time.RFC3339), EventHash: h0}
	}
	c := retainedCommit{Schema: "charter.retained-commit.v1", Deployment: b.deployment, Slot: slot, Tenant: tenant, Project: project, Turn: turn, EventHash: h0,
		Admission: &retainedAdmission{IdempotencyDigest: pp09Digest(tenant, project, turn), Fingerprint: SHA256([]byte("synthetic request " + turn))}, Event: rec}
	signed, err := signRetainedCommit(c, key)
	if err != nil {
		return VersionRef{}, err
	}
	mv, err := w.Create(ctx, slot, signed, until)
	if err != nil {
		return VersionRef{}, err
	}
	ref := VersionRef{Key: slot, Version: mv}
	if !complete {
		return ref, nil
	}
	mrec, err := w.Read(ctx, slot, mv)
	if err != nil {
		return VersionRef{}, err
	}
	pred := retainedMarkerReceipt{Bucket: b.bucket, Key: slot, Version: mv, SHA256: SHA256(mrec.Data), Length: uint64(len(mrec.Data)), Mode: mrec.Mode, RetainUntil: mrec.Until.UTC().Format(time.RFC3339)}
	ev := Event{"schema_version": "1.0.0", "tenant_id": tenant, "project_id": project, "matter_id": "matter", "turn_id": turn, "seq": 1, "type": TypeTurnInterrupted, "actor": map[string]any{"kind": "service", "id": "recovery"}, "payload": map[string]any{"reason": "crash_recovery", "disclosure": DisclosureNone}, "prev_hash": h0, "recorded_at": "2020-01-01T00:00:01.000Z"}
	if err := Seal(ev); err != nil {
		return VersionRef{}, err
	}
	d1, err := checkedBody(ev)
	if err != nil {
		return VersionRef{}, err
	}
	h1 := str(ev, "event_hash")
	k1 := b.eventKey(tenant, turn, h1)
	v1, err := w.Create(ctx, k1, d1, until)
	if err != nil {
		return VersionRef{}, err
	}
	r1, err := w.Read(ctx, k1, v1)
	if err != nil {
		return VersionRef{}, err
	}
	c.Seq, c.Slot, c.EventHash, c.Admission, c.Predecessor = 1, b.eventSlot(tenant, turn, 1), h1, nil, &pred
	c.Event = b.receiptFor(tenant, k1, h1, h1, 1, r1)
	raw, err := signRetainedCommit(c, key)
	if err != nil {
		return VersionRef{}, err
	}
	_, err = w.Create(ctx, c.Slot, raw, until)
	return ref, err
}

// ---- in-memory paged store (fake) with page-stream fault injection --------

type pagedMem struct {
	*retainedMemory
	fault func(call int, p *listPage)
	calls int
}

func (m *pagedMem) Page(_ context.Context, prefix, keyM, verM string, max int) (listPage, error) {
	all, _ := m.retainedMemory.Versions(nil, prefix)
	sort.Slice(all, func(i, j int) bool {
		if all[i].Key != all[j].Key {
			return all[i].Key < all[j].Key
		}
		return all[i].VersionID < all[j].VersionID
	})
	i := 0
	if keyM != "" {
		for i < len(all) && (all[i].Key < keyM || all[i].Key == keyM && all[i].VersionID <= verM) {
			i++
		}
	}
	end, trunc := i+max, true
	if end >= len(all) {
		end, trunc = len(all), false
	}
	p := listPage{Refs: append([]s3transport.Ref(nil), all[i:end]...), Truncated: &trunc}
	if trunc {
		k, v := all[end-1].Key, all[end-1].VersionID
		p.NextKey, p.NextVer = &k, &v
	}
	m.calls++
	if m.fault != nil {
		m.fault(m.calls, &p)
	}
	return p, nil
}

func (m *pagedMem) Versions(ctx context.Context, prefix string) ([]s3transport.Ref, error) {
	return m.retainedMemory.Versions(ctx, prefix)
}

var _ = fmt.Sprintf
