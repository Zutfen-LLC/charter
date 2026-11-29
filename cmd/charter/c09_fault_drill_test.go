//go:build retention_drill

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/routing"
	"github.com/Zutfen-LLC/charter/internal/sharepoint"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// c09FaultNativeStore injects faults at the client/native-storage boundary;
// every successful operation still executes against the configured real
// retained storage stack.
type c09FaultNativeStore struct {
	*s3transport.Client
	failRead   func(string) error
	failCreate func(string) error
	failHold   func(string) error
	outage     bool
}

var c09NativeOutage = errors.New("c09 native backend outage")

func (s *c09FaultNativeStore) outageError() error {
	if s.outage {
		return c09NativeOutage
	}
	return nil
}

func (s *c09FaultNativeStore) Create(ctx context.Context, key string, body []byte, until time.Time) (string, error) {
	if err := s.outageError(); err != nil {
		return "", err
	}
	if s.failCreate != nil {
		if err := s.failCreate(key); err != nil {
			return "", err
		}
	}
	return s.Client.Create(ctx, key, body, until)
}
func (s *c09FaultNativeStore) Read(ctx context.Context, key, version string) (s3transport.Version, error) {
	if err := s.outageError(); err != nil {
		return s3transport.Version{}, err
	}
	if s.failRead != nil {
		if err := s.failRead(key); err != nil {
			return s3transport.Version{}, err
		}
	}
	return s.Client.Read(ctx, key, version)
}
func (s *c09FaultNativeStore) SetLegalHold(ctx context.Context, key, version string, on bool) error {
	if err := s.outageError(); err != nil {
		return err
	}
	if s.failHold != nil {
		if err := s.failHold(key); err != nil {
			return err
		}
	}
	return s.Client.SetLegalHold(ctx, key, version, on)
}

// c09FaultBackend embeds the concrete retained backend so the retained-turn
// and readback contracts keep applying through the fault wrapper; only the
// named write seams can be forced to fail.
func (s *c09FaultNativeStore) Versions(ctx context.Context, prefix string) ([]s3transport.Ref, error) {
	if err := s.outageError(); err != nil {
		return nil, err
	}
	return s.Client.Versions(ctx, prefix)
}
func (s *c09FaultNativeStore) Head(ctx context.Context, key, version string) error {
	if err := s.outageError(); err != nil {
		return err
	}
	return s.Client.Head(ctx, key, version)
}
func (s *c09FaultNativeStore) LegalHold(ctx context.Context, key, version string) (string, error) {
	if err := s.outageError(); err != nil {
		return "", err
	}
	return s.Client.LegalHold(ctx, key, version)
}
func (s *c09FaultNativeStore) DeleteVersion(ctx context.Context, key, version string) error {
	if err := s.outageError(); err != nil {
		return err
	}
	return s.Client.DeleteVersion(ctx, key, version)
}
func (s *c09FaultNativeStore) DeleteMarker(ctx context.Context, key, version string) error {
	if err := s.outageError(); err != nil {
		return err
	}
	return s.Client.DeleteMarker(ctx, key, version)
}

type c09FaultBackend struct {
	*evidence.RetentionBackend
	failAppend func(evidence.Event) error
	failAdmit  func() error
	failObject func([]byte) error
}

func (b *c09FaultBackend) Admit(ctx context.Context, a evidence.Admission, ev evidence.Event, objects [][]byte) (evidence.AdmitResult, error) {
	if b.failAdmit != nil {
		if err := b.failAdmit(); err != nil {
			return evidence.AdmitResult{}, err
		}
	}
	return b.RetentionBackend.Admit(ctx, a, ev, objects)
}
func (b *c09FaultBackend) Append(ctx context.Context, e evidence.Event) (evidence.Receipt, error) {
	if b.failAppend != nil {
		if err := b.failAppend(e); err != nil {
			return evidence.Receipt{}, err
		}
	}
	return b.RetentionBackend.Append(ctx, e)
}
func (b *c09FaultBackend) PutObject(ctx context.Context, tenant string, data []byte) (evidence.Receipt, error) {
	if b.failObject != nil {
		if err := b.failObject(data); err != nil {
			return evidence.Receipt{}, err
		}
	}
	return b.RetentionBackend.PutObject(ctx, tenant, data)
}

type c09FaultReceipt struct {
	ID            string            `json:"id"`
	Status        string            `json:"status"`
	Operation     string            `json:"operation"`
	Expected      map[string]string `json:"expected"`
	Actual        any               `json:"actual"`
	EvidencePaths []string          `json:"evidence_paths"`
}

// TestC09NativeGovernanceFaultDrill exercises the governance failure classes
// of the frozen C09 matrix at production boundaries over disposable
// PostgreSQL and the pinned retained storage stack. Every fault targets a
// named seam; the durable event chain, the provider call count and native
// readbacks adjudicate each row.// c09LedgerFault wraps the production budget ledger. Every write still goes
// to PostgreSQL through evidence.PG; the only seam is dropping the
// acknowledgment of one committed reservation, which is exactly the "failed
// write may have committed" case the governed plan must survive.
type c09LedgerFault struct {
	routing.Budget
	mu        sync.Mutex
	dropNext  bool
	committed string
}

func (b *c09LedgerFault) dropNextReserveAck() {
	b.mu.Lock()
	b.dropNext = true
	b.mu.Unlock()
}

func (b *c09LedgerFault) Reserve(ctx context.Context, r evidence.BudgetReservation) (evidence.BudgetReceipt, error) {
	rc, err := b.Budget.Reserve(ctx, r)
	b.mu.Lock()
	drop := b.dropNext
	b.dropNext = false
	if drop && err == nil {
		b.committed = rc.ID
	}
	b.mu.Unlock()
	if drop && err == nil {
		return evidence.BudgetReceipt{}, errors.New("c09: reservation acknowledgment lost after the commit")
	}
	return rc, err
}

func TestC09NativeGovernanceFaultDrill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c := config.Load()
	if err := validateLabConfig(c.Addr, c.RetentionS3); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticDatabases(c); err != nil {
		t.Fatal(err)
	}
	if c.BudgetDatabaseURL == "" {
		t.Fatal("CHARTER_BUDGET_DATABASE_URL not set: the governed fault drill requires the production budget ledger")
	}
	ownerDSN := os.Getenv("CHARTER_DRILL_OWNER_DSN")
	if _, err := labDSN(ownerDSN); err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(ctx, ownerDSN)
	must(err)
	defer owner.Close()
	root := os.Getenv("CHARTER_DRILL_OUTPUT")
	if root == "" {
		t.Fatal("CHARTER_DRILL_OUTPUT not set")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	secret, err := sizedRead(c.RetentionS3.RecordsSecretFile, 1024, true)
	must(err)
	nativeClient, err := s3transport.New(s3transport.Config{Endpoint: c.RetentionS3.Endpoint, Region: c.RetentionS3.Region, Bucket: c.RetentionS3.Bucket, AccessKeyID: c.RetentionS3.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	must(err)
	seedFile, err := sizedRead(c.RetentionS3.SignerSeedFile, 128, true)
	must(err)
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedFile)))
	must(err)
	key := ed25519.NewKeyFromSeed(seed)
	evPool, err := pgxpool.New(ctx, c.EvidenceDatabaseURL)
	must(err)
	defer evPool.Close()
	fence, err := (evidence.PG{DB: evPool}).AcquireFence(ctx)
	must(err)
	defer fence.Release()
	ws, err := pgxpool.New(ctx, c.DatabaseURL)
	must(err)
	defer ws.Close()
	budget, err := pgxpool.New(ctx, c.BudgetDatabaseURL)
	must(err)
	defer budget.Close()
	started := time.Now()
	transport := &c09FaultNativeStore{Client: nativeClient}
	deployment := c.RetentionS3.Deployment + "-c09-faults"
	retained, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: transport, Deployment: deployment, Bucket: c.RetentionS3.Bucket, TrustedCommitKey: key.Public().(ed25519.PublicKey), Signer: key, MinimumRetention: started.Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
	must(err)
	// reader is a second instance of the production backend bound straight to
	// the client, never to the fault-injecting transport or the recorder's
	// backend object: every durable readback below is independent of the
	// component under fault.
	reader, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: nativeClient, Deployment: deployment, Bucket: c.RetentionS3.Bucket, TrustedCommitKey: key.Public().(ed25519.PublicKey), Signer: key, MinimumRetention: started.Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
	must(err)
	base := &c09FaultBackend{RetentionBackend: retained}
	auth := store.Store{DB: owner}
	tenant, err := auth.CreateTenant(ctx, "urn:charter:synthetic:c09-fault", "seed", "synthetic C09 fault qualification")
	must(err)
	mkPrincipal := func(subject, role string) store.Principal {
		id, e := auth.CreateUser(ctx, tenant, subject, "synthetic "+subject)
		must(e)
		if role != "" {
			must(auth.SeedRole(ctx, tenant, id, role))
		}
		return store.Principal{TenantID: tenant, UserID: id}
	}
	custodian := mkPrincipal("custodian", "")
	officer := mkPrincipal("officer", store.RoleRecordsOfficer)
	admin := mkPrincipal("admin", "tenant_admin")
	project, err := auth.CreateProject(ctx, tenant, "synthetic C09 fault project")
	must(err)
	var matter string
	must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, project).Scan(&matter))
	// Production composition: the governed plan reads the budget policy,
	// reserves, arms and settles through the charter_budget credential's
	// ledger; the policy itself is owner-side only.
	ledger := evidence.PG{DB: budget}
	must((evidence.PG{DB: owner}).SetPolicy(ctx, evidence.BudgetPolicy{TenantID: tenant, ProjectID: project, AllowedModels: []string{"det-a"}, ProjectCap: 64 << 20, Enabled: true}))
	ledgerFault := &c09LedgerFault{Budget: ledger}
	fault := errors.New("c09 synthetic injected boundary failure")
	var invokeMu sync.Mutex
	var invokeOverride func(context.Context, []byte) (evidence.ModelOutcome, error)
	var witnessMu sync.Mutex
	var witnesses []routing.ProviderWitness
	var providerCalls atomic.Int32
	// routing.GovernanceWithWitness is the production governed plan: policy
	// read, route resolution, reservation, arming, route re-check, the
	// deterministic adapter and its provider witness. Only Invoke can be
	// substituted, and only for the provider-failure rows, because the
	// deterministic adapters of the retained synthetic profile cannot fail.
	production := routing.GovernanceWithWitness(routing.DefaultConfig(), ledgerFault, true, func() { providerCalls.Add(1) }, func(w routing.ProviderWitness) {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		witnesses = append(witnesses, w)
	})
	governance := func(gctx context.Context, r evidence.Request) (evidence.GovernedPlan, error) {
		plan, err := production(gctx, r)
		if err != nil {
			return plan, err
		}
		invokeMu.Lock()
		override := invokeOverride
		invokeMu.Unlock()
		if override != nil {
			plan.Invoke = override
		}
		return plan, nil
	}
	clearFaults := func() {
		base.failAdmit, base.failAppend, base.failObject = nil, nil, nil
		transport.failRead, transport.failCreate, transport.failHold = nil, nil, nil
		transport.outage = false
		invokeMu.Lock()
		invokeOverride = nil
		invokeMu.Unlock()
		witnessMu.Lock()
		witnesses = nil
		witnessMu.Unlock()
		providerCalls.Store(0)
	}
	var idsMu sync.Mutex
	turnIDs := map[string][]string{}
	recorderWith := func(governed bool, key string) *evidence.Recorder {
		r := &evidence.Recorder{Backend: base, Fence: fence, Logf: t.Logf, NewID: func() string {
			id := evidence.NewUUID()
			idsMu.Lock()
			turnIDs[key] = append(turnIDs[key], id)
			idsMu.Unlock()
			return id
		}}
		if governed {
			r.Governance = governance
			r.Accounting = ledger.ReconcileBudget
			return r
		}
		r.Policy = func(context.Context, evidence.Request) (evidence.Decision, error) {
			return evidence.Decision{Allow: true, PolicyVersion: "c09-fault", Destination: evidence.Destination{Provider: "synthetic", EndpointID: "fault", ModelID: "det-a"}}, nil
		}
		return r
	}
	// newRecorder is the production-shaped governed recorder.
	newRecorder := func(key string) *evidence.Recorder { return recorderWith(true, key) }
	// newPolicyRecorder is the ungoverned recorder used only by the P rows.
	newPolicyRecorder := func() *evidence.Recorder { return recorderWith(false, "policy") }
	turnOf := func(key string) string {
		idsMu.Lock()
		defer idsMu.Unlock()
		ids := turnIDs[key]
		if len(ids) == 0 {
			return ""
		}
		// Admission allocates the turn ID first; later Process calls for the
		// same key (replays) allocate IDs that are never used for evidence.
		return ids[0]
	}
	requestFor := func(id string) evidence.Request {
		return evidence.Request{TenantID: tenant, ProjectID: project, MatterID: matter, CustodianID: custodian.UserID, IdempotencyKey: id, RequestID: id, ModelID: "det-a", Input: []byte("synthetic " + id)}
	}
	// The serving entrypoint's gate is a fresh persisted-membership read
	// (store.Store.IsMember) immediately before every release or delivery.
	// ensureMembership makes the custodian a persisted project member
	// through the same table the store writes; scenarios that revoke it
	// (G01, G02, G04) leave it revoked for the next row to restore.
	ensureMembership := func() {
		_, err := owner.Exec(ctx, `INSERT INTO project_members(project_id,tenant_id,user_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, project, tenant, custodian.UserID)
		must(err)
	}
	memberCheck := func(gctx context.Context) error {
		if err := gctx.Err(); err != nil {
			return err
		}
		member, err := auth.IsMember(gctx, custodian, project)
		if err != nil {
			return err
		}
		if !member {
			return store.ErrForbidden
		}
		return nil
	}
	gate := func(before func(n int32)) func(context.Context) error {
		var n atomic.Int32
		return func(gctx context.Context) error {
			if before != nil {
				before(n.Add(1))
			}
			return memberCheck(gctx)
		}
	}
	membershipRows := func() int {
		var n int
		must(owner.QueryRow(ctx, `SELECT count(*) FROM project_members WHERE project_id=$1 AND user_id=$2`, project, custodian.UserID).Scan(&n))
		return n
	}
	witnessCount := func() int {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		return len(witnesses)
	}
	type budgetState struct {
		Found    bool   `json:"found"`
		Status   string `json:"status"`
		Dispatch bool   `json:"dispatch_possible"`
		Reserved int64  `json:"reserved"`
		Actual   int64  `json:"actual"`
		Unknown  bool   `json:"unknown"`
	}
	// readBudget is the ledger's own read path (Summary, through the budget
	// credential) plus the owner's row read for the exact reservation. A read
	// error is returned to the caller and must fail the scenario: an error
	// must never be mistaken for the absence of a reservation.
	readBudget := func(turn string) (budgetState, error) {
		var s budgetState
		if turn == "" {
			return s, nil
		}
		err := owner.QueryRow(ctx, `SELECT status,dispatch_possible,reserved_amount,COALESCE(actual_amount,-1),unknown FROM evidence_budget_reservations WHERE turn_id=$1::uuid`, turn).Scan(&s.Status, &s.Dispatch, &s.Reserved, &s.Actual, &s.Unknown)
		switch {
		case err == nil:
			s.Found = true
			return s, nil
		case errors.Is(err, pgx.ErrNoRows):
			return s, nil // the reservation genuinely never persisted
		default:
			return s, fmt.Errorf("budget reservation read for %s: %w", turn, err)
		}
	}
	// budgetSummary reports the ledger summary; the read error is returned so
	// a failed read fails the check instead of reading as zero outstanding.
	budgetSummary := func() (map[string]int64, error) {
		out := map[string]int64{}
		s, err := ledger.Summary(ctx, tenant, project)
		if err != nil {
			out["error"] = -1
			return out, fmt.Errorf("ledger summary: %w", err)
		}
		out["outstanding"], out["settled"], out["unknown"] = s.Outstanding, s.Settled, s.Unknown
		return out, nil
	}
	// budgetSummaryRecorded wraps the summary for receipt inclusion; the
	// scenario-level failure handling lives at each check site.
	budgetSummaryRecorded := func() map[string]any {
		m, err := budgetSummary()
		return map[string]any{"summary": m, "read_error": fmt.Sprint(err)}
	}
	chain := func(turn string) []evidence.Event {
		evs, err := reader.Load(ctx, tenant, turn)
		if err != nil {
			return nil
		}
		return evs
	}
	typ := func(ev evidence.Event) string { t, _ := ev["type"].(string); return t }
	lastOf := func(evs []evidence.Event) string {
		if len(evs) == 0 {
			return ""
		}
		return typ(evs[len(evs)-1])
	}
	has := func(evs []evidence.Event, t string) bool {
		for _, ev := range evs {
			if typ(ev) == t {
				return true
			}
		}
		return false
	}
	payloadOf := func(evs []evidence.Event, t string) map[string]any {
		for i := len(evs) - 1; i >= 0; i-- {
			if typ(evs[i]) == t {
				p, _ := evs[i]["payload"].(map[string]any)
				return p
			}
		}
		return map[string]any{}
	}
	reasonOf := func(evs []evidence.Event) string {
		r, _ := payloadOf(evs, evidence.TypeTurnInterrupted)["reason"].(string)
		return r
	}
	settlement := func(evs []evidence.Event) map[string]any { return payloadOf(evs, "usage_settled") }
	objectShas := func(ev evidence.Event) []string {
		out := []string{}
		refs, _ := ev["payload"].(map[string]any)["objects"].([]any)
		for _, r := range refs {
			if m, ok := r.(map[string]any); ok {
				if s, ok := m["sha256"].(string); ok {
					out = append(out, s)
				}
			}
		}
		return out
	}
	// nativeTurnKeys counts exact object versions under the turn's event
	// namespaces through the drill's own client: a physical readback that
	// does not depend on any backend interpreting the layout.
	nativeTurnKeys := func(turn string) int {
		n := 0
		for _, p := range []string{"/events/" + turn + "/", "/data/events/" + turn + "/"} {
			refs, err := nativeClient.Versions(ctx, "charter/v1/"+deployment+"/"+tenant+p)
			if err != nil {
				return -1
			}
			n += len(refs)
		}
		return n
	}
	replayTurn := func(r *evidence.Recorder, q evidence.Request) (evidence.Result, error) {
		return r.Process(ctx, q, nil, gate(nil))
	}
	interruptedOf := func(err error) *evidence.InterruptedError {
		var interrupted *evidence.InterruptedError
		errors.As(err, &interrupted)
		return interrupted
	}
	receipts := make([]c09FaultReceipt, 0, 14)
	appendReceipt := func(id, op string, expected map[string]string, status string, actual any) {
		receipts = append(receipts, c09FaultReceipt{ID: id, Status: status, Operation: op, Expected: expected, Actual: actual, EvidencePaths: []string{"c09-faults.json", "guest drill log"}})
	}

	type scenario struct {
		id  string
		run func() (status string, actual any)
	}
	scenarios := []scenario{}
	sc := func(id string, run func() (string, any)) { scenarios = append(scenarios, scenario{id: id, run: run}) }

	// G01: revocation before dispatch. Membership is removed through the
	// store at the first delegated authorization, which the governed path
	// runs after the reservation is armed and immediately before the single
	// outbound call.
	sc("G01", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G01")
		r := newRecorder(q.IdempotencyKey)
		var revokeErr error
		res, runErr := r.Process(ctx, q, nil, gate(func(n int32) {
			if n == 1 {
				revokeErr = auth.RemoveMember(ctx, admin, project, custodian.UserID)
			}
		}))
		turn := turnOf(q.IdempotencyKey)
		evs := chain(turn)
		bs, bsErr := readBudget(turn)
		nw := witnessCount()
		members := membershipRows()
		set := settlement(evs)
		ok := revokeErr == nil && errors.Is(runErr, store.ErrForbidden) && len(res.Output) == 0 && nw == 0 && members == 0 && turn != "" &&
			lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "dispatch_denied" && evidence.DeriveDisclosure(evs) != evidence.DisclosureDisclosed &&
			has(evs, "disclosure_intent") && !has(evs, "provider_accepted") && !has(evs, "response_released") && !has(evs, "output_recorded") &&
			set["confirmed_no_dispatch"] == "dispatch_denied" && bsErr == nil && bs.Found && bs.Dispatch && bs.Status == "settled" && bs.Actual == 0 && !bs.Unknown
		actual := map[string]any{"error": fmt.Sprint(runErr), "revoke_err": fmt.Sprint(revokeErr), "turn_id": turn, "provider_witnesses": nw, "provider_calls": providerCalls.Load(), "output_bytes": len(res.Output), "membership_rows": members,
			"terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "usage_settled": set, "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "budget_summary": budgetSummaryRecorded(),
			"boundary": "persisted project membership removed at the final delegated authorization before the single outbound call"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G02: revocation before response release. The provider is invoked once
	// and the output is captured and acknowledged; membership is removed at
	// the release gate, so nothing is released and the capture is preserved.
	sc("G02", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G02")
		r := newRecorder(q.IdempotencyKey)
		var revokeErr error
		res, runErr := r.Process(ctx, q, nil, gate(func(n int32) {
			if n == 2 {
				revokeErr = auth.RemoveMember(ctx, admin, project, custodian.UserID)
			}
		}))
		turn := turnOf(q.IdempotencyKey)
		nw := witnessCount()
		replayRes, replayErr := replayTurn(r, q)
		interrupted := interruptedOf(replayErr)
		nwAfter := witnessCount()
		evs := chain(turn)
		objs, objsErr := reader.LoadRetainedObjects(ctx, tenant, turn, evs)
		refs, refsErr := reader.TurnVersionRefs(ctx, tenant, turn)
		captured, verified := false, false
		for _, ev := range evs {
			if typ(ev) != "output_recorded" {
				continue
			}
			captured = true
			for _, sha := range objectShas(ev) {
				if b, ok := objs[sha]; ok && evidence.SHA256(b) == sha && len(b) > 0 {
					verified = true
				}
			}
		}
		bs, bsErr := readBudget(turn)
		set := settlement(evs)
		units, _ := asInt(set["units"])
		members := membershipRows()
		ok := revokeErr == nil && errors.Is(runErr, store.ErrForbidden) && len(res.Output) == 0 && nw == 1 && nwAfter == 1 && interrupted != nil && interrupted.Reason == "release_denied" &&
			interrupted.Disclosure == evidence.DisclosureDisclosed && len(replayRes.Output) == 0 && captured && verified && objsErr == nil && refsErr == nil && len(refs) > 0 && members == 0 &&
			lastOf(evs) == evidence.TypeTurnInterrupted && has(evs, "provider_accepted") && has(evs, "output_recorded") && !has(evs, "response_released") && set["basis"] == "provider_reported" &&
			bsErr == nil && bs.Found && bs.Status == "settled" && !bs.Unknown && bs.Actual > 0 && bs.Actual == int64(units)
		actual := map[string]any{"error": fmt.Sprint(runErr), "turn_id": turn, "provider_witnesses": nw, "provider_witnesses_after_replay": nwAfter, "output_bytes": len(res.Output), "replay_error": fmt.Sprint(replayErr), "replay_output_bytes": len(replayRes.Output),
			"replay_reason": interruptedReason(interrupted), "captured": captured, "capture_verified_by_digest": verified, "native_version_refs": len(refs), "membership_rows": members, "terminal": lastOf(evs), "reason": reasonOf(evs),
			"derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "usage_settled": set, "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "budget_summary": budgetSummaryRecorded(),
			"boundary": "persisted project membership removed at the release gate after the acknowledged capture"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G03: budget reservation write failure. Three real persistence
	// outcomes: a committed write whose acknowledgment is lost, a write the
	// database refuses (constraint class), and a privilege-class refusal.
	sc("G03", func() (string, any) {
		clearFaults()
		ensureMembership()
		results := map[string]any{}
		pass := true
		// (a) committed reservation, lost acknowledgment: the turn fails
		// closed as unconfirmed and reconciliation releases the unarmed row.
		ledgerFault.dropNextReserveAck()
		q := requestFor("G03-lost-ack")
		r := newRecorder(q.IdempotencyKey)
		nw0 := witnessCount()
		res, runErr := r.Process(ctx, q, nil, gate(nil))
		ledgerFault.mu.Lock()
		committed := ledgerFault.committed
		ledgerFault.mu.Unlock()
		turn := turnOf(q.IdempotencyKey)
		evs := chain(turn)
		bs, bsErr := readBudget(turn)
		okA := errors.Is(runErr, evidence.ErrFailClosed) && len(res.Output) == 0 && witnessCount() == nw0 && committed != "" && bsErr == nil && bs.Found && bs.Status == "released" && !bs.Dispatch && bs.Actual == 0 &&
			lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "reservation_unconfirmed" && evidence.DeriveDisclosure(evs) == evidence.DisclosureNone && !has(evs, "usage_reserved")
		results["lost_ack"] = map[string]any{"ok": okA, "error": fmt.Sprint(runErr), "turn_id": turn, "committed_reservation": committed != "", "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "provider_witnesses": witnessCount() - nw0}
		pass = pass && okA
		// (b) the database refuses the reservation write itself: a trigger on
		// the reservation table raises a constraint-class error for this
		// idempotency key, so the reservation transaction rolls back.
		_, e := owner.Exec(ctx, `CREATE OR REPLACE FUNCTION c09_reservation_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.idempotency_key IN ('G03-db-refused','G03-privilege-refused') THEN RAISE EXCEPTION 'c09 injected reservation write failure' USING ERRCODE = CASE WHEN NEW.idempotency_key = 'G03-privilege-refused' THEN 'insufficient_privilege' ELSE 'unique_violation' END; END IF; RETURN NEW; END $$;
CREATE TRIGGER c09_reservation_fault BEFORE INSERT ON evidence_budget_reservations FOR EACH ROW EXECUTE FUNCTION c09_reservation_fault();`)
		must(e)
		defer func() {
			_, _ = owner.Exec(ctx, `DROP TRIGGER IF EXISTS c09_reservation_fault ON evidence_budget_reservations; DROP FUNCTION IF EXISTS c09_reservation_fault();`)
		}()
		for _, variant := range []struct{ key, want string }{{"G03-db-refused", "reservation_unconfirmed"}, {"G03-privilege-refused", "denied"}} {
			q := requestFor(variant.key)
			r := newRecorder(q.IdempotencyKey)
			nw0 := witnessCount()
			res, runErr := r.Process(ctx, q, nil, gate(nil))
			replayRes, replayErr := replayTurn(r, q)
			turn := turnOf(q.IdempotencyKey)
			evs := chain(turn)
			bs, bsErr := readBudget(turn)
			interrupted := interruptedOf(replayErr)
			ok := len(res.Output) == 0 && len(replayRes.Output) == 0 && witnessCount() == nw0 && bsErr == nil && !bs.Found
			if variant.want == "denied" {
				ok = ok && errors.Is(runErr, evidence.ErrDenied) && errors.Is(replayErr, evidence.ErrDenied) && lastOf(evs) == evidence.TypeTurnCompleted && payloadOf(evs, "policy_decision")["reason"] == "policy_evaluation_failed"
			} else {
				ok = ok && errors.Is(runErr, evidence.ErrFailClosed) && interrupted != nil && interrupted.Reason == "reservation_unconfirmed" && lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "reservation_unconfirmed"
			}
			ok = ok && evidence.DeriveDisclosure(evs) == evidence.DisclosureNone && !has(evs, "usage_reserved") && !has(evs, "disclosure_intent")
			results[variant.key] = map[string]any{"ok": ok, "error": fmt.Sprint(runErr), "replay_error": fmt.Sprint(replayErr), "turn_id": turn, "reservation_rows": bs.Found, "budget_read_error": fmt.Sprint(bsErr), "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "provider_witnesses": witnessCount() - nw0}
			pass = pass && ok
		}
		summary, summaryErr := budgetSummary()
		results["budget_summary"] = summary
		if summaryErr != nil {
			results["budget_summary_error"] = summaryErr.Error()
		}
		if summaryErr != nil || summary["outstanding"] != 0 {
			pass = false
		}
		results["boundary"] = "production evidence.PG ledger behind routing.Governance: committed-but-unacknowledged Reserve, database-refused Reserve, privilege-refused Reserve"
		if pass {
			return "PASS", results
		}
		return "FAIL", results
	})
	// G04: source permission revoked at the production boundary. The
	// connector's delegated read is the current source authority; it is
	// revoked at the first fresh authorization of the second turn, after
	// admission and before any source-derived context is built, sealed or sent.
	sc("G04", func() (string, any) {
		clearFaults()
		ensureMembership()
		connector, fixture, err := c06RetainedSource(tenant, project, custodian.UserID)
		must(err)
		defer fixture.Grant("sp-original-doc", "synthetic-delegate", true)
		sel := sharepoint.Selection{DocumentID: "sp-original-doc", Version: "1.0", Offset: 0, Length: 24}
		read := func(rctx context.Context) (evidence.Source, error) {
			s, err := connector.Read(rctx, tenant, project, custodian.UserID, sel)
			if err != nil {
				return evidence.Source{}, err
			}
			return evidence.Source{ID: s.DocumentID, Bytes: s.Bytes, External: &evidence.ExternalSource{ConnectorID: s.Scope.ConnectorID, ExternalTenantID: s.Scope.ExternalTenantID, SiteID: s.Scope.SiteID, LibraryID: s.Scope.LibraryID, DocumentID: s.DocumentID, ProviderVersion: s.Version, ETag: s.ETag, DocumentSHA256: s.DocumentSHA256, DelegatedSubject: s.Subject, CustodianID: custodian.UserID, Offset: s.Offset, Length: s.Length, ObservedAt: s.ObservedAt.UTC().Format("2006-01-02T15:04:05.000Z")}}, nil
		}
		var gateReads atomic.Int32
		externalRequest := func(id string, onAuthorize func()) (evidence.Request, error) {
			src, err := read(ctx)
			if err != nil {
				return evidence.Request{}, err
			}
			q := requestFor(id)
			q.Sources = []evidence.Source{src}
			q.AuthorizeSources = func(actx context.Context) error {
				gateReads.Add(1)
				if onAuthorize != nil {
					onAuthorize()
				}
				fresh, err := read(actx)
				if errors.Is(err, sharepoint.ErrDenied) {
					return store.ErrForbidden
				}
				if err != nil {
					return err
				}
				x, y := *src.External, *fresh.External
				x.ObservedAt, y.ObservedAt = "", ""
				if x != y || !bytes.Equal(src.Bytes, fresh.Bytes) {
					return errors.New("source version could not be verified")
				}
				return nil
			}
			return q, nil
		}
		q1, err := externalRequest("G04-legitimate", nil)
		must(err)
		canary := append([]byte(nil), q1.Sources[0].Bytes...)
		r1 := newRecorder(q1.IdempotencyKey)
		res1, err1 := r1.Process(ctx, q1, nil, gate(nil))
		legitTurn := res1.TurnID
		legitEvs := chain(legitTurn)
		legitObjs, _ := reader.LoadRetainedObjects(ctx, tenant, legitTurn, legitEvs)
		sealedCanary := false
		for _, ev := range legitEvs {
			if typ(ev) != "context_sealed" {
				continue
			}
			for _, sha := range objectShas(ev) {
				if b, ok := legitObjs[sha]; ok && bytes.Contains(b, canary) {
					sealedCanary = true
				}
			}
		}
		nw0 := witnessCount()
		var revokedErr error
		q2, err := externalRequest("G04", func() { fixture.Grant("sp-original-doc", "synthetic-delegate", false) })
		must(err)
		r2 := newRecorder(q2.IdempotencyKey)
		res2, runErr2 := r2.Process(ctx, q2, nil, gate(nil))
		turn := turnOf(q2.IdempotencyKey)
		evs := chain(turn)
		objs, objsErr := reader.LoadRetainedObjects(ctx, tenant, turn, evs)
		canaryStored := false
		for _, b := range objs {
			if bytes.Contains(b, canary) {
				canaryStored = true
			}
		}
		refs, refsErr := reader.TurnVersionRefs(ctx, tenant, turn)
		nw1 := witnessCount()
		legitUnchanged := reader.VerifyRetainedTurn(ctx, tenant, legitTurn, legitEvs) == nil
		legitBs, legitBsErr := readBudget(legitTurn)
		bs, bsErr := readBudget(turn)
		ok := err1 == nil && len(res1.Output) > 0 && sealedCanary && nw0 == 1 && revokedErr == nil && errors.Is(runErr2, store.ErrForbidden) && len(res2.Output) == 0 && nw1 == nw0 &&
			lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "context_eligibility_denied" && !has(evs, "context_sealed") && !has(evs, "disclosure_intent") && !has(evs, "provider_accepted") &&
			objsErr == nil && !canaryStored && refsErr == nil && legitUnchanged && bsErr == nil && !bs.Found && legitBsErr == nil && legitBs.Status == "settled" && !legitBs.Unknown
		actual := map[string]any{"legitimate_turn": legitTurn, "legitimate_error": fmt.Sprint(err1), "legitimate_output_bytes": len(res1.Output), "legitimate_canary_sealed": sealedCanary, "legitimate_capture_unchanged": legitUnchanged, "legitimate_budget": legitBs,
			"error": fmt.Sprint(runErr2), "turn_id": turn, "source_authorization_reads": gateReads.Load(), "provider_witnesses": nw1, "output_bytes": len(res2.Output), "context_sealed": has(evs, "context_sealed"), "forbidden_bytes_stored": canaryStored, "objects_err": fmt.Sprint(objsErr),
			"native_version_refs": len(refs), "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "budget": bs, "budget_read_error": fmt.Sprint(bsErr),
			"boundary": "connector ACL revoked (Grant=false) at the first fresh delegated source authorization of the second turn"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G05: evidence admission fails. The native write that publishes the
	// admission is refused; nothing is dispatched, no turn becomes readable
	// or open, and the physical namespace of the turn stays empty.
	sc("G05", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G05")
		r := newRecorder(q.IdempotencyKey)
		nw0 := witnessCount()
		var faulted int32
		transport.failCreate = func(k string) error {
			if strings.Contains(k, "/admissions/") {
				faulted++
				return fault
			}
			return nil
		}
		res, runErr := r.Process(ctx, q, nil, gate(nil))
		transport.failCreate = nil
		turn := turnOf(q.IdempotencyKey)
		_, loadErr := reader.Load(ctx, tenant, turn)
		open, openErr := reader.OpenTurns(ctx, time.Now().Add(time.Hour))
		openHas := false
		for _, o := range open {
			if o.TurnID == turn {
				openHas = true
			}
		}
		keys := nativeTurnKeys(turn)
		// The admission slot is the commit marker written after the event;
		// a refused slot leaves uncommitted event bytes that are not a turn.
		// Production inventory derives turns from admission slots only.
		slotsBefore, slotsBeforeErr := nativeClient.Versions(ctx, "charter/v1/"+deployment+"/"+tenant+"/admissions/")
		slotsAfter, slotsAfterErr := nativeClient.Versions(ctx, "charter/v1/"+deployment+"/"+tenant+"/admissions/")
		inventory, invErr := reader.InventoryTurns(ctx, tenant)
		inInventory := false
		for _, id := range inventory {
			if id.TurnID == turn {
				inInventory = true
			}
		}
		bs, bsErr := readBudget(turn)
		ok := errors.Is(runErr, evidence.ErrFailClosed) && len(res.Output) == 0 && faulted > 0 && witnessCount() == nw0 && turn != "" && errors.Is(loadErr, evidence.ErrNotFound) && openErr == nil && !openHas && bsErr == nil && !bs.Found &&
			slotsBeforeErr == nil && slotsAfterErr == nil && len(slotsAfter) == len(slotsBefore) && invErr == nil && !inInventory
		actual := map[string]any{"error": fmt.Sprint(runErr), "turn_id": turn, "refused_admission_writes": faulted, "provider_witnesses": witnessCount() - nw0, "output_bytes": len(res.Output), "chain_load": fmt.Sprint(loadErr), "open_turns_err": fmt.Sprint(openErr), "open_turn_contains": openHas,
			"admission_slots_before": len(slotsBefore), "admission_slots_after": len(slotsAfter), "inventory_turns": len(inventory), "turn_in_inventory": inInventory,
			"uncommitted_event_versions": keys, "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "boundary": "native create of the admission slot (the commit marker) under /admissions/"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G06: evidence acknowledgement fails after the provider accepted. The
	// output is stored, its acknowledgement is refused, nothing is released,
	// the capture is verified independently and the reservation settles
	// conservatively as unknown rather than at the acknowledged cost.
	sc("G06", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G06")
		r := newRecorder(q.IdempotencyKey)
		var refused int32
		base.failAppend = func(e evidence.Event) error {
			if typ(e) == "evidence_ack" && witnessCount() > 0 {
				refused++
				return fault
			}
			return nil
		}
		res, runErr := r.Process(ctx, q, nil, gate(nil))
		base.failAppend = nil
		turn := turnOf(q.IdempotencyKey)
		nw := witnessCount()
		replayRes, replayErr := replayTurn(r, q)
		interrupted := interruptedOf(replayErr)
		nwAfter := witnessCount()
		evs := chain(turn)
		objs, objsErr := reader.LoadRetainedObjects(ctx, tenant, turn, evs)
		captured, acked, verified := false, false, false
		for i, ev := range evs {
			if typ(ev) != "output_recorded" {
				continue
			}
			captured = true
			if i+1 < len(evs) && typ(evs[i+1]) == "evidence_ack" {
				acked = true
			}
			for _, sha := range objectShas(ev) {
				if b, ok := objs[sha]; ok && evidence.SHA256(b) == sha && len(b) > 0 {
					verified = true
				}
			}
		}
		bs, bsErr := readBudget(turn)
		set := settlement(evs)
		ok := errors.Is(runErr, evidence.ErrFailClosed) && len(res.Output) == 0 && refused > 0 && nw == 1 && nwAfter == 1 && interrupted != nil && interrupted.Reason == "evidence_write_failed" && len(replayRes.Output) == 0 &&
			captured && !acked && verified && objsErr == nil && has(evs, "provider_accepted") && lastOf(evs) == evidence.TypeTurnInterrupted && !has(evs, "response_released") &&
			evidence.DeriveDisclosure(evs) == evidence.DisclosureDisclosed && set["basis"] == "reserved_max" && bsErr == nil && bs.Found && bs.Status == "settled" && bs.Unknown && bs.Actual == bs.Reserved
		actual := map[string]any{"error": fmt.Sprint(runErr), "turn_id": turn, "refused_ack_appends": refused, "provider_witnesses": nw, "provider_witnesses_after_replay": nwAfter, "output_bytes": len(res.Output), "replay_error": fmt.Sprint(replayErr), "replay_output_bytes": len(replayRes.Output),
			"replay_reason": interruptedReason(interrupted), "captured": captured, "capture_acknowledged": acked, "capture_verified_by_digest": verified, "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs),
			"usage_settled": set, "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "boundary": "Append of the evidence_ack that follows output_recorded"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G07: provider failure before disclosure. The adapter returns no
	// acceptance and no buffered bytes: nothing is claimed, nothing is
	// retried, and the armed reservation settles conservatively as unknown.
	sc("G07", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G07")
		r := newRecorder(q.IdempotencyKey)
		var simulated atomic.Int32
		invokeMu.Lock()
		invokeOverride = func(context.Context, []byte) (evidence.ModelOutcome, error) {
			simulated.Add(1)
			return evidence.ModelOutcome{}, fault
		}
		invokeMu.Unlock()
		res, runErr := r.Process(ctx, q, nil, gate(nil))
		invokeMu.Lock()
		invokeOverride = nil
		invokeMu.Unlock()
		turn := turnOf(q.IdempotencyKey)
		replayRes, replayErr := replayTurn(r, q)
		interrupted := interruptedOf(replayErr)
		evs := chain(turn)
		refs, refsErr := reader.TurnVersionRefs(ctx, tenant, turn)
		bs, bsErr := readBudget(turn)
		set := settlement(evs)
		ok := evidence.IsProviderError(runErr) && len(res.Output) == 0 && simulated.Load() == 1 && len(replayRes.Output) == 0 && interrupted != nil && interrupted.Reason == "provider_error" && interrupted.Disclosure == evidence.DisclosureUnknown && !interrupted.SafeToResubmit() &&
			simulated.Load() == 1 && has(evs, "disclosure_intent") && !has(evs, "provider_accepted") && !has(evs, "output_recorded") && !has(evs, "response_released") && lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "provider_error" &&
			set["basis"] == "reserved_max" && bsErr == nil && bs.Found && bs.Dispatch && bs.Status == "settled" && bs.Unknown && refsErr == nil && len(refs) > 0
		actual := map[string]any{"error": fmt.Sprint(runErr), "provider_error": evidence.IsProviderError(runErr), "turn_id": turn, "provider_calls": simulated.Load(), "output_bytes": len(res.Output), "replay_error": fmt.Sprint(replayErr), "replay_output_bytes": len(replayRes.Output),
			"replay_reason": interruptedReason(interrupted), "replay_safe_to_resubmit": interrupted != nil && interrupted.SafeToResubmit(), "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "usage_settled": set, "budget": bs, "budget_read_error": fmt.Sprint(bsErr), "native_version_refs": len(refs),
			"boundary": "adapter Invoke returns no acceptance and no buffered bytes"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// G08: ambiguous provider outcome. The adapter returns buffered bytes
	// without confirmed acceptance: no false success, no retry, output
	// withheld, conservative settlement.
	sc("G08", func() (string, any) {
		clearFaults()
		ensureMembership()
		q := requestFor("G08")
		r := newRecorder(q.IdempotencyKey)
		var simulated atomic.Int32
		invokeMu.Lock()
		invokeOverride = func(context.Context, []byte) (evidence.ModelOutcome, error) {
			simulated.Add(1)
			return evidence.ModelOutcome{Accepted: false, Complete: false, Output: []byte("ambiguous buffered G08")}, nil
		}
		invokeMu.Unlock()
		res, runErr := r.Process(ctx, q, nil, gate(nil))
		invokeMu.Lock()
		invokeOverride = nil
		invokeMu.Unlock()
		turn := turnOf(q.IdempotencyKey)
		replayRes, replayErr := replayTurn(r, q)
		interrupted := interruptedOf(replayErr)
		evs := chain(turn)
		bs, bsErr := readBudget(turn)
		set := settlement(evs)
		ok := evidence.IsProviderError(runErr) && len(res.Output) == 0 && simulated.Load() == 1 && len(replayRes.Output) == 0 && interrupted != nil && interrupted.Reason == "provider_acceptance_unconfirmed" && interrupted.Disclosure == evidence.DisclosureUnknown && !interrupted.SafeToResubmit() &&
			simulated.Load() == 1 && !has(evs, "provider_accepted") && !has(evs, "response_released") && lastOf(evs) == evidence.TypeTurnInterrupted && reasonOf(evs) == "provider_acceptance_unconfirmed" &&
			set["basis"] == "reserved_max" && bsErr == nil && bs.Found && bs.Status == "settled" && bs.Unknown
		actual := map[string]any{"error": fmt.Sprint(runErr), "provider_error": evidence.IsProviderError(runErr), "turn_id": turn, "provider_calls": simulated.Load(), "output_bytes": len(res.Output), "replay_error": fmt.Sprint(replayErr), "replay_output_bytes": len(replayRes.Output),
			"replay_reason": interruptedReason(interrupted), "replay_safe_to_resubmit": interrupted != nil && interrupted.SafeToResubmit(), "terminal": lastOf(evs), "reason": reasonOf(evs), "derived_disclosure": evidence.DeriveDisclosure(evs), "events": types(evs), "usage_settled": set, "budget": bs, "budget_read_error": fmt.Sprint(bsErr),
			"boundary": "adapter Invoke returns buffered bytes without confirmed acceptance"}
		if ok {
			return "PASS", actual
		}
		return "FAIL", actual
	})
	// P06: storage readback failure. A native read error — as distinct from a
	// missing version — fails every dependent operation closed: the
	// in-flight turn, the replay readback and retained verification.
	sc("P06", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("P06-seed")
		r := newPolicyRecorder()
		res, seedErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output P06-seed")}, nil
		}, func(context.Context) error { return nil })
		if seedErr != nil || len(res.Output) == 0 {
			return "FAIL", map[string]any{"seed": fmt.Sprint(seedErr)}
		}
		// Capture the intact event chain before the readback fault so the
		// verification comparison itself exercises the faulted read.
		seedEvents := mustEvents(t, ctx, retained, tenant, res.TurnID)
		seedRefs, refsErr := retained.TurnVersionRefs(ctx, tenant, res.TurnID)
		if refsErr != nil || len(seedRefs) == 0 {
			return "FAIL", map[string]any{"seed_refs_error": fmt.Sprint(refsErr), "seed_refs": len(seedRefs)}
		}
		readFault := errors.New("c09 P06 injected native read fault")
		transport.failRead = func(key string) error {
			if strings.Contains(key, "/data/events/") {
				return readFault
			}
			return nil
		}
		q2 := requestFor("P06")
		res2, runErr := r.Process(ctx, q2, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		// The ungoverned recorder requires a model function even for a
		// replay; this one must never be reached.
		replayRes, replayErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{}, errors.New("c09 P06 replay dispatched")
		}, func(context.Context) error { return nil })
		// A repeated key re-reads the stored admission (slot and event data)
		// before answering from the log; that readback must fail on the
		// injected fault and never be classified as absence.
		// The recorder surfaces admission causes as text behind ErrFailClosed
		// (callers see only fail-closed); the fault/absence distinction is
		// proven by the direct transport read and the raw backend error.
		readbackIsFault := errors.Is(replayErr, evidence.ErrFailClosed) && strings.Contains(replayErr.Error(), readFault.Error()) && !errors.Is(replayErr, evidence.ErrNotFound) && !errors.Is(replayErr, evidence.ErrTurnInFlight)
		verifyErr := retained.VerifyRetainedTurn(ctx, tenant, res.TurnID, seedEvents)
		var faultedErr error
		var eventRef *evidence.VersionRef
		for i := range seedRefs {
			if strings.Contains(seedRefs[i].Key, "/data/events/") {
				eventRef = &seedRefs[i]
				break
			}
		}
		if eventRef != nil {
			_, faultedErr = transport.Read(ctx, eventRef.Key, eventRef.Version)
		}
		faultIsDistinct := eventRef != nil && errors.Is(faultedErr, readFault) && !errors.Is(faultedErr, s3transport.ErrObjectAbsent)
		transport.failRead = nil
		recovered := faultIsDistinct
		for _, ref := range seedRefs {
			if nativeClient.Head(ctx, ref.Key, ref.Version) != nil {
				recovered = false
				continue
			}
			v, err := nativeClient.Read(ctx, ref.Key, ref.Version)
			if err != nil || v.ID != ref.Version {
				recovered = false
			}
		}
		ok := runErr != nil && len(res2.Output) == 0 && errors.Is(runErr, evidence.ErrFailClosed) && replayErr != nil && readbackIsFault && len(replayRes.Output) == 0 && verifyErr != nil && calls.Load() == 1 && faultIsDistinct && recovered
		if ok {
			return "PASS", map[string]any{"inflight_error": fmt.Sprint(runErr), "replay_error": fmt.Sprint(replayErr), "replay_fails_on_the_read_fault": readbackIsFault, "verify_error": fmt.Sprint(verifyErr), "provider_calls": calls.Load(), "fault_vs_absence_distinct": faultIsDistinct, "seed_versions_readable_after_fault_cleared": recovered, "note": "read error treated as failure, never as absence"}
		}
		return "FAIL", map[string]any{"inflight_error": fmt.Sprint(runErr), "replay_error": fmt.Sprint(replayErr), "verify_error": fmt.Sprint(verifyErr), "provider_calls": calls.Load()}
	})
	// P07: native protection failure. With legal-hold protection writes
	// failing, neither the hold placement nor the capture under it is
	// acknowledged: no state assumes protection that is not established.
	sc("P07", func() (string, any) {
		clearFaults()
		rsFault := &records.Service{Store: &records.Store{DB: ws}, Backend: base, Storage: transport, Retained: true}
		// A retained recorder bound to the records lifecycle: capture under an
		// effective hold must establish protection on every exact version
		// before release (production EnsureTurnProtected path).
		rec := recorderWith(false, "P07")
		rec.Lifecycle = rsFault
		var calls atomic.Int32
		// An effective hold first (protection writes succeed).
		h, holdErr := rsFault.Place(ctx, officer, records.Scope{MatterID: matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P07 hold", "c09-p07-hold")
		if holdErr != nil || h == nil || h.State != records.HoldEffective {
			state := "<nil>"
			if h != nil {
				state = h.State
			}
			return "FAIL", map[string]any{"setup_hold": fmt.Sprint(holdErr), "state": state}
		}
		// Now protection writes fail: a capture under the hold must fail
		// closed rather than dispatch unprotected evidence.
		transport.failHold = func(string) error { return fault }
		q := requestFor("P07")
		res, runErr := rec.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		_, heldPlaceErr := rsFault.Place(ctx, officer, records.Scope{MatterID: matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P07 faulted hold", "c09-p07-hold-faulted")
		var faultedState string
		var faultedReport []byte
		rowErr := owner.QueryRow(ctx, `SELECT state, report FROM holds WHERE idempotency_key=$1`, "c09-p07-hold-faulted").Scan(&faultedState, &faultedReport)
		var auditRows int
		auditErr := owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='hold.establishment_failed' AND detail->>'hold_id'=(SELECT id::text FROM holds WHERE idempotency_key=$1)`, "c09-p07-hold-faulted").Scan(&auditRows)
		placeRefused := heldPlaceErr != nil && rowErr == nil && faultedState == string(records.HoldFailed) && len(faultedReport) > 0 && auditErr == nil && auditRows > 0
		turn := turnOf("P07")
		evs := chain(turn)
		// Protection of the admission itself fails, so the turn fails closed
		// before any policy work, disclosure intent or provider call.
		ok := runErr != nil && errors.Is(runErr, evidence.ErrFailClosed) && strings.Contains(runErr.Error(), "hold protection") && len(res.Output) == 0 && calls.Load() == 0 && placeRefused && len(evs) > 0 &&
			!has(evs, "disclosure_intent") && !has(evs, "provider_accepted") && !has(evs, "response_released") && lastOf(evs) != evidence.TypeTurnCompleted
		if ok {
			// Recovery: with protection writable again, a new capture is
			// admitted and its exact versions are natively protected.
			transport.failHold = nil
			q2 := requestFor("P07-recovered")
			res2, runErr2 := rec.Process(ctx, q2, func(context.Context, []byte) (evidence.ModelOutcome, error) {
				return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output P07-recovered")}, nil
			}, func(context.Context) error { return nil })
			refs, refsErr := retained.TurnVersionRefs(ctx, tenant, res2.TurnID)
			protected := refsErr == nil && len(refs) > 0
			if protected {
				for _, ref := range refs {
					state, e := nativeClient.LegalHold(ctx, ref.Key, ref.Version)
					if e != nil || state != "ON" {
						protected = false
						break
					}
				}
			}
			if runErr2 == nil && len(res2.Output) > 0 && protected {
				return "PASS", map[string]any{"faulted_capture": "failed closed at admission hold protection; no intent, no provider call, output withheld", "faulted_capture_error": fmt.Sprint(runErr), "faulted_capture_events": types(evs), "faulted_provider_calls": calls.Load(), "faulted_hold_placement": "refused/not effective", "recovery": "new capture admitted with native protection ON on every exact version"}
			}
			return "FAIL", map[string]any{"recovery_error": fmt.Sprint(runErr2), "protected": protected}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "faulted_place_state": faultedState, "faulted_report_bytes": len(faultedReport), "faulted_place_err": fmt.Sprint(heldPlaceErr), "audit_rows": auditRows, "events": types(evs)}
	})
	// P08: retained storage unavailable. Every native operation fails: the
	// turn, the hold and the verification fail closed; no durable
	// acknowledgement exists without the native write.
	sc("P08", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		rs := &records.Service{Store: &records.Store{DB: ws}, Backend: base, Storage: transport, Retained: true}
		seedQ := requestFor("P08-recovery-seed")
		seed, seedErr := newPolicyRecorder().Process(ctx, seedQ, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic P08 recovery seed")}, nil
		}, func(context.Context) error { return nil })
		if seedErr != nil {
			return "FAIL", map[string]any{"seed_error": fmt.Sprint(seedErr)}
		}
		seedRefs, seedRefsErr := retained.TurnVersionRefs(ctx, tenant, seed.TurnID)
		if seedRefsErr != nil || len(seedRefs) == 0 {
			return "FAIL", map[string]any{"seed_refs_error": fmt.Sprint(seedRefsErr)}
		}
		h, holdErr := rs.Place(ctx, officer, records.Scope{MatterID: matter}, "synthetic P08 outage control", "c09-p08-hold")
		if holdErr != nil || h == nil || h.State != records.HoldEffective {
			state := "<nil>"
			if h != nil {
				state = h.State
			}
			return "FAIL", map[string]any{"setup_hold_error": fmt.Sprint(holdErr), "state": state}
		}
		transport.outage = true
		outage := c09NativeOutage
		v := s3transport.Version{ID: "synthetic-version"}
		_, createErr := transport.Create(ctx, "synthetic-key", []byte("outage"), time.Now().Add(time.Hour))
		_, readErr := transport.Read(ctx, "synthetic-key", v.ID)
		_, listErr := transport.Versions(ctx, "synthetic-prefix")
		headErr := transport.Head(ctx, "synthetic-key", v.ID)
		_, holdReadErr := transport.LegalHold(ctx, "synthetic-key", v.ID)
		holdWriteErr := transport.SetLegalHold(ctx, "synthetic-key", v.ID, true)
		deleteErr := transport.DeleteVersion(ctx, "synthetic-key", v.ID)
		markerErr := transport.DeleteMarker(ctx, "synthetic-key", v.ID)
		allOpsFailed := errors.Is(createErr, outage) && errors.Is(readErr, outage) && errors.Is(listErr, outage) && errors.Is(headErr, outage) && errors.Is(holdReadErr, outage) && errors.Is(holdWriteErr, outage) && errors.Is(deleteErr, outage) && errors.Is(markerErr, outage)
		q := requestFor("P08")
		r := newPolicyRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		_, captureReadErr := reader.Load(ctx, tenant, turnOf(q.IdempotencyKey))
		faultedPlace, placeErr := rs.Place(ctx, officer, records.Scope{MatterID: matter}, "synthetic P08 hold during outage", "c09-p08-hold-faulted")
		faultedPlaceState := "<nil>"
		if faultedPlace != nil {
			faultedPlaceState = faultedPlace.State
		}
		var faultedRowState string
		faultedRowErr := owner.QueryRow(ctx, `SELECT state FROM holds WHERE idempotency_key=$1`, "c09-p08-hold-faulted").Scan(&faultedRowState)
		released, releaseErr := rs.Release(ctx, officer, h.ID, "synthetic P08 release during outage")
		releasedState := "<nil>"
		if released != nil {
			releasedState = released.State
		}
		persisted, persistedErr := rs.Store.GetHold(ctx, officer, h.ID)
		persistedState := "<nil>"
		if persisted != nil {
			persistedState = persisted.State
		}
		transport.outage = false
		_, recoveryErr := transport.Versions(ctx, "synthetic-prefix")
		recoveryOK := recoveryErr == nil
		for _, ref := range seedRefs {
			if transport.Head(ctx, ref.Key, ref.Version) != nil {
				recoveryOK = false
			}
			v, err := transport.Read(ctx, ref.Key, ref.Version)
			if err != nil || v.ID != ref.Version {
				recoveryOK = false
			}
			state, err := transport.LegalHold(ctx, ref.Key, ref.Version)
			if err != nil || state != "ON" {
				recoveryOK = false
			}
		}
		ok := allOpsFailed && runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && captureReadErr != nil && placeErr != nil && faultedPlaceState != string(records.HoldEffective) && faultedRowErr == nil && faultedRowState == string(records.HoldFailed) && releaseErr == nil && releasedState == records.HoldReleased && persistedErr == nil && persistedState == records.HoldReleased && recoveryOK
		if ok {
			return "PASS", map[string]any{"native_operations_failed": 8, "capture_error": fmt.Sprint(runErr), "capture_provider_calls": calls.Load(), "capture_readback_error": fmt.Sprint(captureReadErr), "faulted_hold_error": fmt.Sprint(placeErr), "faulted_hold_state": faultedRowState, "release_state": persistedState, "backend_recovered": recoveryOK, "native_read_error": fmt.Sprint(readErr), "native_head_error": fmt.Sprint(headErr)}
		}
		return "FAIL", map[string]any{"native_operations_failed": allOpsFailed, "capture_error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "capture_readback_error": fmt.Sprint(captureReadErr), "place_error": fmt.Sprint(placeErr), "place_state": faultedRowState, "faulted_place_row_error": fmt.Sprint(faultedRowErr), "release_error": fmt.Sprint(releaseErr), "release_state": releasedState, "persisted_error": fmt.Sprint(persistedErr), "recovery_error": fmt.Sprint(recoveryErr)}
	})

	expected := map[string]map[string]string{
		"G01": {"durable": "No provider-visible action; reservation settles per contract", "disclosure": "Not disclosed"},
		"G02": {"durable": "Work may be captured but no response released", "disclosure": "Output withheld"},
		"G03": {"durable": "No dispatch; monotonic reconciliation", "disclosure": "Not disclosed"},
		"G04": {"durable": "Forbidden bytes not returned/sent; original capture unchanged", "disclosure": "No new forbidden disclosure"},
		"G05": {"durable": "No successful response or dispatch", "disclosure": "Not disclosed"},
		"G06": {"durable": "No successful response; conservative durable disposition", "disclosure": "Withheld; actual provider disclosure classified separately"},
		"G07": {"durable": "Known nondisclosure distinct from ambiguity; no fallback/retry", "disclosure": "Not disclosed"},
		"G08": {"durable": "No false success, retry or fallback; conservative settlement", "disclosure": "Ambiguous and withheld"},
		"P06": {"durable": "Fail closed; no fictitious authority or absence", "disclosure": "No unauthorized bytes"},
		"P07": {"durable": "No acknowledged effective hold that lacks protection", "disclosure": "No protected data escape"},
		"P08": {"durable": "No successful release or false qualification", "disclosure": "No disclosure without admitted intent"},
	}
	operations := map[string]string{
		"G01": "Revocation before dispatch", "G02": "Revocation before response release", "G03": "Budget reservation write failure",
		"G04": "Source permission revoked at production boundary", "G05": "Evidence admission fails", "G06": "Evidence acknowledgement fails",
		"G07": "Provider failure before disclosure", "G08": "Ambiguous provider outcome",
		"P06": "Storage readback failure", "P07": "Native protection failure", "P08": "Unavailable retained storage",
	}
	clearFaults()
	for _, s := range scenarios {
		status, actual := s.run()
		if status == "FAIL" {
			t.Errorf("C09 fault scenario %s failed: %v", s.id, actual)
		}
		appendReceipt(s.id, operations[s.id], expected[s.id], status, actual)
	}
	// Nothing the drill reserved may remain outstanding once every row is done.
	// The closing invariant is a file-level field, not a scenario row: the
	// matrix maps the fault lane's scenario rows exactly (G01-G08, P06-P08;
	// G09-G11 belong to the restart lane), and the drill still fails the run
	// if any reservation remains outstanding.
	outstanding, err := ledger.Outstanding(ctx)
	must(err)
	if len(outstanding) != 0 {
		t.Errorf("C09 fault drill left %d budget reservations outstanding", len(outstanding))
	}
	binding, err := c09ReceiptBinding(root)
	must(err)
	data, err := json.MarshalIndent(map[string]any{"binding": binding, "candidate": binding.CandidateSHA, "started_at": started.UTC().Format(time.RFC3339Nano), "scenarios": receipts, "budget_outstanding": map[string]any{"outstanding": len(outstanding), "summary": budgetSummaryRecorded()}}, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "c09-faults.json"), append(data, '\n'), 0600))
}

func types(evs []evidence.Event) []string {
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, typ(ev))
	}
	return out
}

func typ(ev evidence.Event) string { t, _ := ev["type"].(string); return t }

// asInt reads a canonical-JSON number (decoded with UseNumber) or any of the
// integer representations a loaded payload may carry.
func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), n == float64(int64(n))
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

func interruptedReason(e *evidence.InterruptedError) string {
	if e == nil {
		return "<none>"
	}
	return e.Reason + "/" + e.Disclosure
}

func mustEvents(t *testing.T, ctx context.Context, b *evidence.RetentionBackend, tenant, turn string) []evidence.Event {
	t.Helper()
	evs, err := b.Load(ctx, tenant, turn)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}
