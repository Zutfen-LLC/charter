package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

func recoveryFixture(t *testing.T, expired, terminal bool) (*RetentionBackend, *retainedMemory, VersionRef, VersionRef) {
	t.Helper()
	seed := sha256.Sum256([]byte("synthetic recovery test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	mem := &retainedMemory{objects: map[string]map[string]s3transport.Version{}}
	b, err := NewRetentionBackend(RetentionOptions{Store: mem, Deployment: "dep", Bucket: "archive", TrustedCommitKey: key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	until := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if expired {
		until = time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC)
	}
	ctx := context.Background()
	e := Event{"schema_version": "1.0.0", "tenant_id": "tenant", "project_id": "project", "matter_id": "matter", "turn_id": "turn", "seq": 0, "type": "turn_received", "actor": map[string]any{"kind": "user", "id": "custodian"}, "payload": map[string]any{"custodian_id": "custodian", "input_summary": "synthetic"}, "prev_hash": nil, "recorded_at": "2020-01-01T00:00:00.000Z"}
	if err := Seal(e); err != nil {
		t.Fatal(err)
	}
	data, err := checkedBody(e)
	if err != nil {
		t.Fatal(err)
	}
	hash := str(e, "event_hash")
	eventKey := b.eventKey("tenant", "turn", hash)
	version, err := mem.Create(ctx, eventKey, data, until)
	if err != nil {
		t.Fatal(err)
	}
	digest := SHA256([]byte("synthetic admission"))
	slot := b.prefix + "tenant/admissions/" + digest
	c := retainedCommit{Schema: "charter.retained-commit.v1", Deployment: "dep", Slot: slot, Tenant: "tenant", Project: "project", Turn: "turn", EventHash: hash, Admission: &retainedAdmission{IdempotencyDigest: digest, Fingerprint: SHA256([]byte("synthetic request"))}, Event: retainedObjectReceipt{Deployment: "dep", Tenant: "tenant", EvidenceID: hash, Bucket: "archive", Key: eventKey, Version: version, SHA256: SHA256(data), Length: uint64(len(data)), Mode: "COMPLIANCE", RetainUntil: until.Format(time.RFC3339), EventHash: hash}}
	signed, err := signRetainedCommit(c, key)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := mem.Create(ctx, slot, signed, until)
	if err != nil {
		t.Fatal(err)
	}
	if terminal {
		prev := mem.objects[slot][marker]
		predecessor := retainedMarkerReceipt{Bucket: "archive", Key: slot, Version: marker, SHA256: SHA256(prev.Data), Length: uint64(len(prev.Data)), Mode: "COMPLIANCE", RetainUntil: until.Format(time.RFC3339)}
		event := Event{"schema_version": "1.0.0", "tenant_id": "tenant", "project_id": "project", "matter_id": "matter", "turn_id": "turn", "seq": 1, "type": TypeTurnInterrupted, "actor": map[string]any{"kind": "service", "id": "recovery"}, "payload": map[string]any{"reason": "crash_recovery", "disclosure": DisclosureNone}, "prev_hash": hash, "recorded_at": "2020-01-01T00:00:01.000Z"}
		if err := Seal(event); err != nil {
			t.Fatal(err)
		}
		data, err := checkedBody(event)
		if err != nil {
			t.Fatal(err)
		}
		h := str(event, "event_hash")
		k := b.eventKey("tenant", "turn", h)
		ver, err := mem.Create(ctx, k, data, until)
		if err != nil {
			t.Fatal(err)
		}
		c.Seq, c.Slot, c.EventHash, c.Admission, c.Predecessor = 1, b.eventSlot("tenant", "turn", 1), h, nil, &predecessor
		c.Event = b.receiptFor("tenant", k, h, h, 1, mem.objects[k][ver])
		raw, err := signRetainedCommit(c, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mem.Create(ctx, c.Slot, raw, until); err != nil {
			t.Fatal(err)
		}
	}
	return b, mem, VersionRef{Key: slot, Version: marker}, VersionRef{Key: eventKey, Version: version}
}

// recoveryTransport allows a list/read response to be withheld without
// changing the fixture or using network dependencies.
type recoveryTransport struct {
	*retainedMemory
	readErrors map[VersionRef]error
	listError  error
	extra      []s3transport.Ref
}

func (s *recoveryTransport) Read(ctx context.Context, key, version string) (s3transport.Version, error) {
	if err := s.readErrors[VersionRef{Key: key, Version: version}]; err != nil {
		return s3transport.Version{}, err
	}
	v, err := s.retainedMemory.Read(ctx, key, version)
	if errors.Is(err, ErrNotFound) {
		err = s3transport.ErrObjectAbsent
	}
	return v, err
}

func (s *recoveryTransport) Versions(ctx context.Context, root string) ([]s3transport.Ref, error) {
	if s.listError != nil {
		return nil, s.listError
	}
	refs, err := s.retainedMemory.Versions(ctx, root)
	return append(refs, s.extra...), err
}

var recoveryTurn = TurnRef{TenantID: "tenant", TurnID: "turn"}

func TestRetainedRecoveryScan(t *testing.T) {
	for _, tc := range []struct {
		name              string
		expired, terminal bool
		cutoff            time.Time
		want              recoveryState
		blocks            bool
	}{
		{name: "admitted_without_budget_reservation", want: recoveryOpen},
		{name: "cutoff_not_implied_missing", cutoff: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), want: recoveryAfterCutoff},
		{name: "terminal", terminal: true, want: recoveryTerminal},
		{name: "verified_expired_terminal", expired: true, terminal: true, want: recoveryExpired},
		{name: "expired_open_remains_an_obligation", expired: true, want: recoveryExpiredOpen, blocks: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, mem, _, ref := recoveryFixture(t, tc.expired, tc.terminal)
			before := SHA256(mem.objects[ref.Key][ref.Version].Data)
			got, err := b.discoverRecovery(context.Background(), tc.cutoff, nil)
			if got[recoveryTurn] != tc.want || (err != nil) != tc.blocks {
				t.Fatalf("classified %v, err=%v; want %s", got, err, tc.want)
			}
			if SHA256(mem.objects[ref.Key][ref.Version].Data) != before {
				t.Fatal("recovery discovery rewrote historical bytes")
			}
		})
	}
}

func TestRetainedRecoveryBlocksUncertainCensus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expected recoveryState
		alter    func(*recoveryTransport, VersionRef, VersionRef)
	}{
		{"missing", recoveryMissing, func(s *recoveryTransport, _, r VersionRef) { delete(s.objects[r.Key], r.Version) }},
		{"ambiguous_admission", recoveryDamaged, func(s *recoveryTransport, r, _ VersionRef) {
			s.objects[r.Key]["duplicate"] = s.objects[r.Key][r.Version]
		}},
		{"unknown_read", recoveryUnknown, func(s *recoveryTransport, _, r VersionRef) { s.readErrors[r] = errors.New("synthetic-private-detail") }},
		{"unknown_listing", recoveryUnknown, func(s *recoveryTransport, _, _ VersionRef) { s.listError = errors.New("synthetic-private-detail") }},
		{"read_integrity", recoveryDamaged, func(s *recoveryTransport, _, r VersionRef) { s.readErrors[r] = s3transport.ErrReadIntegrity }},
		{"no_admission", recoveryMissing, func(s *recoveryTransport, r, _ VersionRef) { delete(s.objects[r.Key], r.Version) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, mem, admission, event := recoveryFixture(t, true, true)
			s := &recoveryTransport{retainedMemory: mem, readErrors: map[VersionRef]error{}}
			b.store = s
			tc.alter(s, admission, event)
			n, err := (&Recorder{Backend: b}).Recover(context.Background(), time.Time{})
			var issue recoveryIssue
			if n != 0 || !errors.As(err, &issue) || issue.state != tc.expected || strings.Contains(err.Error(), "synthetic-private-detail") {
				t.Fatalf("count=%d err=%v; want %s", n, err, tc.expected)
			}
		})
	}
}

func TestRetainedRecoveryDispositionNeedsExactAuthority(t *testing.T) {
	b, mem, admission, event := recoveryFixture(t, true, true)
	ctx := context.Background()
	s := &recoveryTransport{retainedMemory: mem, readErrors: map[VersionRef]error{}}
	b.store = s
	plan := map[VersionRef]RecoveryVersion{}
	refs, err := b.TurnDisposalRefs(ctx, recoveryTurn.TenantID, recoveryTurn.TurnID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range refs {
		plan[r] = RecoveryVersion{}
	}
	catalog := map[TurnRef]RecoveryRecord{recoveryTurn: {Plan: plan}}
	check := func(want recoveryState, blocks bool) {
		t.Helper()
		got, err := b.discoverRecovery(ctx, time.Time{}, catalog)
		if got[recoveryTurn] != want || (err != nil) != blocks {
			t.Fatalf("got=%v err=%v, want %s", got, err, want)
		}
	}
	check(recoveryPlanned, false)
	delete(mem.objects[event.Key], event.Version)
	check(recoveryPartial, false)
	s.readErrors[admission] = errors.New("synthetic outage")
	check(recoveryUnknown, true)
	delete(s.readErrors, admission)
	delete(plan, event)
	check(recoveryDamaged, true)
	plan[event] = RecoveryVersion{}
	for _, r := range refs {
		delete(mem.objects[r.Key], r.Version)
		plan[r] = RecoveryVersion{Gone: true}
	}
	catalog[recoveryTurn] = RecoveryRecord{Disposed: true, Plan: plan}
	check(recoveryDisposed, false)
	catalog[recoveryTurn] = RecoveryRecord{Disposed: true}
	check(recoveryDamaged, true)
}

func TestRetainedBudgetRecoveryReportsEveryOutstandingTurn(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	st := store.Store{DB: db}
	tenant, err := st.CreateTenant(ctx, "pp01-issuer", "tenant", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	project, err := st.CreateProject(ctx, tenant, "project")
	if err != nil {
		t.Fatal(err)
	}
	ledger := PG{DB: db}
	if err := ledger.SetPolicy(ctx, BudgetPolicy{TenantID: tenant, ProjectID: project, LocalOnly: true, AllowedModels: []string{"det-a"}, ProjectCap: 100}); err != nil {
		t.Fatal(err)
	}
	var turns []TurnRef
	for _, key := range []string{"first", "second"} {
		turn := TurnRef{TenantID: tenant, TurnID: NewUUID()}
		receipt, err := ledger.Reserve(ctx, BudgetReservation{TenantID: tenant, ProjectID: project, TurnID: turn.TurnID, IdempotencyKey: key, ModelID: "det-a", Destination: Destination{Provider: "synthetic", EndpointID: "local", ModelID: "a"}, Amount: 7})
		if err != nil {
			t.Fatal(err)
		}
		if err = ledger.MarkDispatchPossible(ctx, receipt.ID); err != nil {
			t.Fatal(err)
		}
		turns = append(turns, turn)
	}
	b, _, _, _ := recoveryFixture(t, false, false)
	err = ledger.RecoverBudget(ctx, b)
	if err == nil {
		t.Fatal("missing retained evidence cleared budget recovery")
	}
	for _, turn := range turns {
		if !strings.Contains(err.Error(), recoveryID(turn)) {
			t.Fatalf("unreported obligation %s", recoveryID(turn))
		}
	}
	pending, err := ledger.Outstanding(ctx)
	if err != nil || len(pending) != len(turns) {
		t.Fatalf("unverified reservations were modified: %v", err)
	}
	for _, row := range pending {
		if row.Reservation.Amount != 7 || !row.DispatchPossible {
			t.Fatal("unverified reservation was downgraded")
		}
	}
}

func TestRetainedRecoveryAccountsForKnownButUnlistedRecords(t *testing.T) {
	ctx := context.Background()
	b, _, _, _ := recoveryFixture(t, false, false)
	known := TurnRef{TenantID: "tenant", TurnID: "catalogued"}
	orphan := TurnRef{TenantID: "tenant", TurnID: "orphan-plan"}
	catalog := map[TurnRef]RecoveryRecord{known: {}, orphan: {CatalogMissing: true}}
	states, err := b.discoverRecovery(ctx, time.Time{}, catalog)
	if len(states) != 3 || states[recoveryTurn] != recoveryOpen || states[known] != recoveryMissing || states[orphan] != recoveryDamaged || err == nil || !strings.Contains(err.Error(), recoveryID(known)) || !strings.Contains(err.Error(), recoveryID(orphan)) {
		t.Fatalf("incomplete recovery inventory: %v, %v", states, err)
	}
	recorder := &Recorder{Backend: b, RecoveryCatalog: func(context.Context) (map[TurnRef]RecoveryRecord, error) { return catalog, nil }}
	if n, err := recorder.Recover(ctx, time.Time{}); n != 0 || err == nil {
		t.Fatalf("an unresolved census must stop recovery before writes: count=%d err=%v", n, err)
	}
}

func TestRetainedRecoveryPreservesHistoricalAdmissionPlan(t *testing.T) {
	b, mem, admission, event := recoveryFixture(t, true, false)
	ctx := context.Background()
	b.store = &recoveryTransport{retainedMemory: mem}
	catalog := map[TurnRef]RecoveryRecord{recoveryTurn: {Plan: map[VersionRef]RecoveryVersion{admission: {}, event: {}}}}
	check := func(want recoveryState, blocked bool) {
		t.Helper()
		got, err := b.discoverRecovery(ctx, time.Time{}, catalog)
		if got[recoveryTurn] != want || (err != nil) != blocked {
			t.Fatalf("got %v %v; want %s", got, err, want)
		}
	}
	// An intact open admission is not a disposition. An existing plan
	// can explain an exact loss, not declare intact open work finished.
	check(recoveryDamaged, true)
	delete(mem.objects[event.Key], event.Version)
	check(recoveryPartial, false)
	delete(mem.objects[admission.Key], admission.Version)
	catalog[recoveryTurn] = RecoveryRecord{Disposed: true, Plan: map[VersionRef]RecoveryVersion{admission: {Gone: true}, event: {Gone: true}}}
	check(recoveryDisposed, false)
	// No synthetic terminal event, deletion, or relaxation of serving.
	if _, err := b.Load(ctx, recoveryTurn.TenantID, recoveryTurn.TurnID); !errors.Is(err, ErrNotFound) {
		t.Fatal("disposition changed serving authority")
	}
}
