//go:build retention_drill

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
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
// readbacks adjudicate each row.
func TestC09NativeGovernanceFaultDrill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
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
	started := time.Now()
	transport := &c09FaultNativeStore{Client: nativeClient}
	retained, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: transport, Deployment: c.RetentionS3.Deployment + "-c09-faults", Bucket: c.RetentionS3.Bucket, TrustedCommitKey: key.Public().(ed25519.PublicKey), Signer: key, MinimumRetention: started.Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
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
	fault := errors.New("c09 synthetic injected boundary failure")
	clearFaults := func() {
		base.failAdmit, base.failAppend, base.failObject = nil, nil, nil
		transport.failRead, transport.failCreate, transport.failHold = nil, nil, nil
		transport.outage = false
	}
	receipts := make([]c09FaultReceipt, 0, 14)
	appendReceipt := func(id, op string, expected map[string]string, status string, actual any) {
		receipts = append(receipts, c09FaultReceipt{ID: id, Status: status, Operation: op, Expected: expected, Actual: actual, EvidencePaths: []string{"c09-faults.json", "guest drill log"}})
	}
	requestFor := func(id string) evidence.Request {
		return evidence.Request{TenantID: tenant, ProjectID: project, MatterID: matter, CustodianID: custodian.UserID, IdempotencyKey: id, RequestID: id, Input: []byte("synthetic " + id)}
	}
	newRecorder := func() *evidence.Recorder {
		return &evidence.Recorder{Backend: base, Fence: fence, Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
			return evidence.Decision{Allow: true, PolicyVersion: "c09-fault", Destination: evidence.Destination{Provider: "synthetic", EndpointID: "fault", ModelID: "det-a"}}, nil
		}}
	}
	interruptedOf := func(err error) *evidence.InterruptedError {
		var interrupted *evidence.InterruptedError
		errors.As(err, &interrupted)
		return interrupted
	}
	// replayTurn re-submits the exact request under the same idempotency key
	// and reports whether a second provider call happened.
	replayTurn := func(r *evidence.Recorder, q evidence.Request, calls *atomic.Int32) (evidence.Result, error) {
		return r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("unexpected re-dispatch")}, nil
		}, func(context.Context) error { return nil })
	}

	type scenario struct {
		id  string
		run func() (status string, actual any)
	}
	scenarios := []scenario{}
	sc := func(id string, run func() (string, any)) { scenarios = append(scenarios, scenario{id: id, run: run}) }

	// G01: revocation before dispatch. The delegated authorization gate runs
	// immediately before the single outbound call; refusing it there proves
	// no provider-visible action occurs after revocation.
	sc("G01", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G01")
		r := newRecorder()
		must(auth.SeedMember(ctx, tenant, project, custodian.UserID))
		var gateCalls atomic.Int32
		gate := func(gctx context.Context) error {
			if gateCalls.Add(1) == 1 {
				if err := auth.RemoveMember(gctx, admin, project, custodian.UserID); err != nil {
					return err
				}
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
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("must not exist")}, nil
		}, gate)
		var membershipRows, turnRows int
		membershipErr := owner.QueryRow(ctx, `SELECT count(*) FROM project_members WHERE project_id=$1 AND user_id=$2`, project, custodian.UserID).Scan(&membershipRows)
		turnErr := evPool.QueryRow(ctx, `SELECT count(*) FROM evidence_turns WHERE tenant_id=$1 AND project_id=$2 AND custodian_id=$3 AND idempotency_key=$4`, tenant, project, custodian.UserID, q.IdempotencyKey).Scan(&turnRows)
		var turnID string
		var turnLookupErr error
		if turnRows == 1 {
			turnLookupErr = evPool.QueryRow(ctx, `SELECT turn_id::text FROM evidence_turns WHERE tenant_id=$1 AND project_id=$2 AND custodian_id=$3 AND idempotency_key=$4`, tenant, project, custodian.UserID, q.IdempotencyKey).Scan(&turnID)
		} else {
			turnLookupErr = evidence.ErrNotFound
		}
		var chainErr error
		if turnID != "" {
			_, chainErr = retained.Load(ctx, tenant, turnID)
		} else {
			chainErr = evidence.ErrNotFound
		}
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && errors.Is(runErr, store.ErrForbidden) && membershipErr == nil && membershipRows == 0 && turnErr == nil && turnRows == 0 && errors.Is(chainErr, evidence.ErrNotFound)
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "boundary": "persisted project membership revoked/read at dispatch gate", "revoked_membership_rows": membershipRows, "evidence_turn_rows": turnRows, "turn_lookup": turnLookupErr.Error(), "load": chainErr.Error(), "disclosure": "none"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "membership_rows": membershipRows, "membership_err": fmt.Sprint(membershipErr), "chain_err": fmt.Sprint(chainErr), "turn_rows": turnRows, "turn_id": turnID, "turn_lookup_err": fmt.Sprint(turnLookupErr), "turn_err": fmt.Sprint(turnErr)}
	})
	// G02: revocation before response release. The release gate runs after
	// the output is durably captured but before release authorization.
	sc("G02", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G02")
		r := newRecorder()
		must(auth.SeedMember(ctx, tenant, project, custodian.UserID))
		var gateCalls atomic.Int32
		gate := func(gctx context.Context) error {
			if gateCalls.Add(1) == 2 {
				if err := auth.RemoveMember(gctx, admin, project, custodian.UserID); err != nil {
					return err
				}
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
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic withheld G02")}, nil
		}, gate)
		_, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		var turnID string
		turnLookupErr := evPool.QueryRow(ctx, `SELECT turn_id::text FROM evidence_turns WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, q.IdempotencyKey).Scan(&turnID)
		var events []evidence.Event
		var chainErr error
		var refs []evidence.VersionRef
		var refsErr error
		var objects map[string][]byte
		var objectsErr error
		if turnLookupErr == nil {
			events, chainErr = retained.Load(ctx, tenant, turnID)
			refs, refsErr = retained.TurnVersionRefs(ctx, tenant, turnID)
			if chainErr == nil {
				objects, objectsErr = retained.LoadRetainedObjects(ctx, tenant, turnID, events)
			}
		} else {
			chainErr, refsErr, objectsErr = evidence.ErrNotFound, evidence.ErrNotFound, evidence.ErrNotFound
		}
		var membershipRows int
		membershipErr := owner.QueryRow(ctx, `SELECT count(*) FROM project_members WHERE project_id=$1 AND user_id=$2`, project, custodian.UserID).Scan(&membershipRows)
		captured := false
		terminal := ""
		if len(events) > 0 {
			terminal, _ = events[len(events)-1]["type"].(string)
		}
		objectsMatch := false
		for _, ev := range events {
			if typ, _ := ev["type"].(string); typ == "output_recorded" {
				captured = true
				p, _ := ev["payload"].(map[string]any)
				ref, _ := p["output"].(map[string]any)
				h, _ := ref["sha256"].(string)
				if b, ok := objects[h]; ok && evidence.SHA256(b) == h && string(b) == "synthetic withheld G02" {
					objectsMatch = true
				}
			}
		}
		clientWithheld := len(res.Output) == 0 && interrupted != nil && (interrupted.Reason == "release_denied" || interrupted.Reason == "turn_interrupted")
		ok := errors.Is(runErr, store.ErrForbidden) && clientWithheld && calls.Load() == 1 && interrupted != nil && errors.Is(replayErr, store.ErrForbidden) && turnLookupErr == nil && chainErr == nil && captured && objectsErr == nil && objectsMatch && refsErr == nil && len(refs) > 0 && membershipErr == nil && membershipRows == 0 && (terminal == "release_denied" || terminal == evidence.TypeTurnInterrupted)
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "captured_record": captured, "captured_bytes_sha256_match": objectsMatch, "native_version_refs": len(refs), "membership_rows": membershipRows, "terminal_event": terminal, "released_event": false}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "replay_err": fmt.Sprint(replayErr), "turn_id": turnID, "turn_lookup_err": fmt.Sprint(turnLookupErr), "chain_err": fmt.Sprint(chainErr), "captured": captured, "objects_err": fmt.Sprint(objectsErr), "objects_match": objectsMatch, "refs_err": fmt.Sprint(refsErr), "refs": len(refs), "membership_err": fmt.Sprint(membershipErr), "membership_rows": membershipRows, "terminal": terminal, "client_withheld": clientWithheld}
	})
	// G03: budget reservation write failure. The governed plan's Reserve
	// seam fails without a denial: the turn fails closed and never uses the
	// unconfirmed reservation to dispatch.
	sc("G03", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G03")
		r := newRecorder()
		r.Policy = nil
		r.Governance = func(context.Context, evidence.Request) (evidence.GovernedPlan, error) {
			return evidence.GovernedPlan{Destination: evidence.Destination{Provider: "synthetic", EndpointID: "fault", ModelID: "det-a"}, PolicyVersion: "c09-fault", RegistryModel: "det-a", Build: func(evidence.Request) ([]byte, error) { return []byte("synthetic governed request"), nil }, Reserve: func(context.Context, string, []byte) (int, error) { return 0, fault }, Arm: func(context.Context, string) error { return nil }, CheckRoute: func(context.Context) error { return nil }, Invoke: func(context.Context, []byte) (evidence.ModelOutcome, error) {
				calls.Add(1)
				return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
			}}, nil
		}
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && errors.Is(runErr, evidence.ErrFailClosed)
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "boundary": "governed Reserve seam (reservation_unconfirmed)"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output)}
	})
	// G04: source permission revoked at the production boundary. The fresh
	// source authorization runs after admission and before any source-derived
	// context is built, sealed or sent.
	sc("G04", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G04")
		q.Sources = []evidence.Source{{ID: "synthetic-source", Version: 1, Bytes: []byte("forbidden source canary G04"), External: &evidence.ExternalSource{DocumentID: "synthetic-doc", ProviderVersion: "v1", ETag: "e1", ConnectorID: "c", ExternalTenantID: "t", SiteID: "s", LibraryID: "l", DelegatedSubject: "subject", CustodianID: q.CustodianID, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Offset: 0, Length: 25}}}
		q.AuthorizeSources = func(context.Context) error { return fault }
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("must not exist")}, nil
		}, func(context.Context) error { return nil })
		evs, _ := retained.Load(ctx, tenant, q.IdempotencyKey)
		sealed := false
		for _, e := range evs {
			if t, _ := e["type"].(string); t == "context_sealed" {
				sealed = true
			}
		}
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && !sealed
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "context_sealed": false, "boundary": "AuthorizeSources before context construction", "forbidden_bytes_delivered": false}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "context_sealed": sealed}
	})
	// G05: evidence admission failure fails the whole turn closed before any
	// dispatch and leaves no readable partial chain.
	sc("G05", func() (string, any) {
		clearFaults()
		base.failAdmit = func() error { return fault }
		var calls atomic.Int32
		q := requestFor("G05")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		var chainErr error
		var turnID string
		turnLookupErr := evPool.QueryRow(ctx, `SELECT turn_id::text FROM evidence_turns WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, q.IdempotencyKey).Scan(&turnID)
		if turnLookupErr == nil && turnID != "" {
			_, chainErr = retained.Load(ctx, tenant, turnID)
		} else if errors.Is(turnLookupErr, pgx.ErrNoRows) {
			chainErr = evidence.ErrNotFound
		} else {
			chainErr = turnLookupErr
		}
		turnRows := 0
		turnCountErr := evPool.QueryRow(ctx, `SELECT count(*) FROM evidence_turns WHERE tenant_id=$1 AND project_id=$2 AND custodian_id=$3 AND idempotency_key=$4`, tenant, project, custodian.UserID, q.IdempotencyKey).Scan(&turnRows)
		var eventRows int
		eventCountErr := evPool.QueryRow(ctx, `SELECT count(*) FROM evidence_events e JOIN evidence_turns t ON t.tenant_id=e.tenant_id AND t.turn_id=e.turn_id WHERE t.tenant_id=$1 AND t.project_id=$2 AND t.custodian_id=$3 AND t.idempotency_key=$4`, tenant, project, custodian.UserID, q.IdempotencyKey).Scan(&eventRows)
		absent := errors.Is(chainErr, evidence.ErrNotFound)
		noTurn := turnCountErr == nil && turnRows == 0 && errors.Is(turnLookupErr, pgx.ErrNoRows)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && absent && noTurn && eventCountErr == nil && eventRows == 0
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "durable_chain_readback": chainErr.Error(), "postgres_turn_rows": turnRows, "postgres_event_rows": eventRows, "turn_lookup": turnLookupErr.Error(), "boundary": "backend Admit"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "load_err": fmt.Sprint(chainErr), "turn_id": turnID, "turn_lookup_err": fmt.Sprint(turnLookupErr), "turn_rows": turnRows, "turn_count_err": fmt.Sprint(turnCountErr), "event_rows": eventRows, "event_count_err": fmt.Sprint(eventCountErr), "native_absent": absent, "postgres_absent": noTurn}
	})
	// G06: evidence acknowledgement failure after the provider call. Output
	// is withheld; the durable chain classifies the actual provider
	// disclosure separately from delivery.
	sc("G06", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		base.failAppend = func(e evidence.Event) error {
			if t, _ := e["type"].(string); t == "evidence_ack" && calls.Load() > 0 {
				return fault
			}
			return nil
		}
		q := requestFor("G06")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic withheld G06")}, nil
		}, func(context.Context) error { return nil })
		_, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		var turnID string
		turnLookupErr := evPool.QueryRow(ctx, `SELECT turn_id::text FROM evidence_turns WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, q.IdempotencyKey).Scan(&turnID)
		var events []evidence.Event
		var chainErr error
		if turnLookupErr == nil && turnID != "" {
			events, chainErr = retained.Load(ctx, tenant, turnID)
		} else if errors.Is(turnLookupErr, pgx.ErrNoRows) {
			chainErr = evidence.ErrNotFound
		} else {
			chainErr = turnLookupErr
		}
		terminal := ""
		if len(events) > 0 {
			terminal, _ = events[len(events)-1]["type"].(string)
		}
		var turnRows int
		turnCountErr := evPool.QueryRow(ctx, `SELECT count(*) FROM evidence_turns WHERE tenant_id=$1 AND project_id=$2 AND custodian_id=$3 AND idempotency_key=$4`, tenant, project, custodian.UserID, q.IdempotencyKey).Scan(&turnRows)
		readbackOK := chainErr == nil && terminal == evidence.TypeTurnInterrupted && turnLookupErr == nil && turnCountErr == nil && turnRows == 1
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && interrupted != nil && readbackOK
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "boundary": "output acknowledgement append", "event_chain_readback": terminal, "evidence_turn_rows": turnRows}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "replay_err": fmt.Sprint(replayErr), "chain_err": fmt.Sprint(chainErr), "turn_id": turnID, "turn_lookup_err": fmt.Sprint(turnLookupErr), "terminal": terminal, "turn_rows": turnRows, "turn_count_err": fmt.Sprint(turnCountErr)}
	})
	// G07: provider failure before disclosure. The adapter attests the call
	// failed with no acceptance and no buffered bytes; the control plane
	// still derives the conservative unknown (never claimed as none or
	// disclosed), and no retry or fallback occurs.
	sc("G07", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G07")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{}, fault
		}, func(context.Context) error { return nil })
		replayRes, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		interruptedOK := interrupted != nil && interrupted.Disclosure != evidence.DisclosureDisclosed && !interrupted.SafeToResubmit()
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && len(replayRes.Output) == 0 && interruptedOK
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "provider_witness": "no acceptance, no buffered bytes", "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "replay": "InterruptedError; blind resubmission refused", "distinct_from": "pre-dispatch denials derive none (G01/G03/G04); acceptance derives disclosed (A01/A02)"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "replay_err": fmt.Sprint(replayErr)}
	})
	// G08: ambiguous provider outcome. The adapter returns buffered output
	// without confirmed acceptance: no false success, output withheld,
	// conservative classification, no retry.
	sc("G08", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G08")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: false, Complete: false, Output: []byte("ambiguous buffered output G08")}, nil
		}, func(context.Context) error { return nil })
		replayRes, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		interruptedOK := interrupted != nil && interrupted.Reason == "provider_acceptance_unconfirmed" && interrupted.Disclosure == evidence.DisclosureUnknown && !interrupted.SafeToResubmit()
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && len(replayRes.Output) == 0 && interruptedOK
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "replay": "InterruptedError(unknown); no retry"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "replay_err": fmt.Sprint(replayErr)}
	})
	// P06: storage readback failure. A native read error — as distinct from a
	// missing version — fails every dependent operation closed: the
	// in-flight turn, the replay readback and retained verification.
	sc("P06", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("P06-seed")
		r := newRecorder()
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
		replayRes, replayErr := replayTurn(r, q, &calls)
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
			if err := nativeClient.Head(ctx, ref.Key, ref.Version); err != nil {
				recovered = false
				continue
			}
			v, err := nativeClient.Read(ctx, ref.Key, ref.Version)
			if err != nil || v.ID != ref.Version {
				recovered = false
			}
		}
		ok := runErr != nil && len(res2.Output) == 0 && errors.Is(runErr, evidence.ErrFailClosed) && replayErr != nil && len(replayRes.Output) == 0 && verifyErr != nil && calls.Load() == 1 && faultIsDistinct && recovered
		if ok {
			return "PASS", map[string]any{"inflight_error": fmt.Sprint(runErr), "replay_error": fmt.Sprint(replayErr), "verify_error": fmt.Sprint(verifyErr), "provider_calls": calls.Load(), "note": "read error treated as failure, never as absence"}
		}
		return "FAIL", map[string]any{"inflight_error": fmt.Sprint(runErr), "replay_error": fmt.Sprint(replayErr), "verify_error": fmt.Sprint(verifyErr), "provider_calls": calls.Load()}
	})
	// P07: native protection failure. With legal-hold protection writes
	// failing, neither the hold placement nor the capture under it is
	// acknowledged: no state assumes protection that is not established.
	sc("P07", func() (string, any) {
		clearFaults()
		rsFault := &records.Service{Store: &records.Store{DB: ws}, Backend: base, Storage: transport, Retained: true}
		rec := &evidence.Recorder{Backend: base, Fence: fence, Lifecycle: rsFault, Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
			return evidence.Decision{Allow: true, PolicyVersion: "c09-fault", Destination: evidence.Destination{Provider: "synthetic", EndpointID: "fault", ModelID: "det-a"}}, nil
		}}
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
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && placeRefused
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
				return "PASS", map[string]any{"faulted_capture": "failed closed before dispatch", "faulted_provider_calls": 0, "faulted_hold_placement": "refused/not effective", "recovery": "new capture admitted with native protection ON on every exact version"}
			}
			return "FAIL", map[string]any{"recovery_error": fmt.Sprint(runErr2), "protected": protected}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "faulted_place_state": faultedState, "faulted_report_bytes": len(faultedReport), "faulted_place_err": fmt.Sprint(heldPlaceErr), "audit_rows": auditRows}
	})
	// P08: retained storage unavailable. Every native operation fails: the
	// turn, the hold and the verification fail closed; no durable
	// acknowledgement exists without the native write.
	sc("P08", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		rs := &records.Service{Store: &records.Store{DB: ws}, Backend: base, Storage: transport, Retained: true}
		seedQ := requestFor("P08-recovery-seed")
		seed, seedErr := newRecorder().Process(ctx, seedQ, func(context.Context, []byte) (evidence.ModelOutcome, error) {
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
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		_, captureReadErr := retained.Load(ctx, tenant, q.IdempotencyKey)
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
		var turnRows int
		pgErr := owner.QueryRow(ctx, `SELECT count(*) FROM evidence_turns WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, q.IdempotencyKey).Scan(&turnRows)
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
		ok := allOpsFailed && runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && captureReadErr != nil && placeErr != nil && faultedPlaceState != string(records.HoldEffective) && faultedRowErr == nil && faultedRowState == string(records.HoldFailed) && releaseErr == nil && releasedState == records.HoldReleased && persistedErr == nil && persistedState == records.HoldReleased && pgErr == nil && turnRows == 0 && recoveryOK
		if ok {
			return "PASS", map[string]any{"native_operations_failed": 8, "capture_error": fmt.Sprint(runErr), "capture_provider_calls": calls.Load(), "capture_readback_error": fmt.Sprint(captureReadErr), "faulted_hold_error": fmt.Sprint(placeErr), "faulted_hold_state": faultedRowState, "release_state": persistedState, "postgres_turn_rows": turnRows, "backend_recovered": recoveryOK, "native_read_error": fmt.Sprint(readErr), "native_head_error": fmt.Sprint(headErr)}
		}
		return "FAIL", map[string]any{"native_operations_failed": allOpsFailed, "capture_error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "capture_readback_error": fmt.Sprint(captureReadErr), "place_error": fmt.Sprint(placeErr), "place_state": faultedRowState, "faulted_place_row_error": fmt.Sprint(faultedRowErr), "release_error": fmt.Sprint(releaseErr), "release_state": releasedState, "persisted_error": fmt.Sprint(persistedErr), "turn_rows": turnRows, "pg_error": fmt.Sprint(pgErr), "recovery_error": fmt.Sprint(recoveryErr)}
	})

	expected := map[string]map[string]string{
		"G01": {"durable": "No provider-visible action", "disclosure": "Not disclosed"},
		"G02": {"durable": "Work may be captured but no response released", "disclosure": "Output withheld"},
		"G03": {"durable": "No dispatch; monotonic reconciliation", "disclosure": "Not disclosed"},
		"G04": {"durable": "Forbidden bytes not returned/sent", "disclosure": "No new forbidden disclosure"},
		"G05": {"durable": "No successful response or dispatch", "disclosure": "Not disclosed"},
		"G06": {"durable": "No successful response; conservative durable disposition", "disclosure": "Withheld; classify actual provider disclosure separately"},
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
	data, err := json.MarshalIndent(map[string]any{"candidate": os.Getenv("C09_REPO_HEAD"), "started_at": started.UTC().Format(time.RFC3339Nano), "scenarios": receipts}, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "c09-faults.json"), append(data, '\n'), 0600))
}

func mustEvents(t *testing.T, ctx context.Context, b *evidence.RetentionBackend, tenant, turn string) []evidence.Event {
	t.Helper()
	evs, err := b.Load(ctx, tenant, turn)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}
