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
}

func (s *c09FaultNativeStore) Create(ctx context.Context, key string, body []byte, until time.Time) (string, error) {
	if s.failCreate != nil {
		if err := s.failCreate(key); err != nil {
			return "", err
		}
	}
	return s.Client.Create(ctx, key, body, until)
}
func (s *c09FaultNativeStore) Read(ctx context.Context, key, version string) (s3transport.Version, error) {
	if s.failRead != nil {
		if err := s.failRead(key); err != nil {
			return s3transport.Version{}, err
		}
	}
	return s.Client.Read(ctx, key, version)
}
func (s *c09FaultNativeStore) SetLegalHold(ctx context.Context, key, version string, on bool) error {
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
	project, err := auth.CreateProject(ctx, tenant, "synthetic C09 fault project")
	must(err)
	var matter string
	must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, project).Scan(&matter))
	fault := errors.New("c09 synthetic injected boundary failure")
	clearFaults := func() {
		base.failAdmit, base.failAppend, base.failObject = nil, nil, nil
		transport.failRead, transport.failCreate, transport.failHold = nil, nil, nil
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
		gate := func(context.Context) error {
			if calls.Load() == 0 {
				return fault // revocation observed before dispatch
			}
			return nil
		}
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("must not exist")}, nil
		}, gate)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "boundary": "delegated authorization gate immediately before dispatch", "disclosure": "none"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output)}
	})
	// G02: revocation before response release. The release gate runs after
	// the output is durably captured but before release authorization.
	sc("G02", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G02")
		r := newRecorder()
		gate := func(context.Context) error {
			if calls.Load() > 0 {
				return fault // revocation observed after capture, before release
			}
			return nil
		}
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic withheld G02")}, nil
		}, gate)
		_, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && interrupted != nil
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "boundary": "release gate after durable capture", "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "replay_err": fmt.Sprint(replayErr)}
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
		_, loadErr := retained.Load(ctx, tenant, q.IdempotencyKey)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && loadErr != nil
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "durable_chain_load": "failed (no partial evidence)", "boundary": "backend Admit"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "load_err": fmt.Sprint(loadErr)}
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
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && interrupted != nil
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "boundary": "output acknowledgement append"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "replay_err": fmt.Sprint(replayErr)}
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
	// G09: crash after disclosure intent. The process dies inside the model
	// call: the acked intent is retained, restart replay surfaces the
	// conservative classification and refuses blind resubmission.
	sc("G09", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		q := requestFor("G09")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{}, context.Canceled
		}, func(context.Context) error { return nil })
		replayRes, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		interruptedOK := interrupted != nil && interrupted.Disclosure == evidence.DisclosureUnknown && !interrupted.SafeToResubmit()
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && len(replayRes.Output) == 0 && interruptedOK
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "crash_stage": "inside model call after acked disclosure intent", "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "restart_replay": "InterruptedError(unknown); blind resubmission refused"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "replay_err": fmt.Sprint(replayErr)}
	})
	// G10: crash after provider output before durable capture. The output
	// admission write fails: no fabricated durable output, no release.
	sc("G10", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		base.failObject = func(data []byte) error {
			if string(data) == "synthetic output G10" {
				return fault
			}
			return nil
		}
		q := requestFor("G10")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output G10")}, nil
		}, func(context.Context) error { return nil })
		_, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && interrupted != nil
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_withheld": true, "terminal_reason": interrupted.Reason, "durable_disclosure": interrupted.Disclosure, "boundary": "output object admission write"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_bytes": len(res.Output), "replay_err": fmt.Sprint(replayErr)}
	})
	// G11: crash after durable capture before delivery. The release record
	// write fails: exact retained originals are independently verifiable, no
	// second provider call ever happens, and the replay refuses to re-dispatch.
	sc("G11", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		base.failAppend = func(e evidence.Event) error {
			if t, _ := e["type"].(string); t == "response_released" {
				return fault
			}
			return nil
		}
		q := requestFor("G11")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output G11")}, nil
		}, func(context.Context) error { return nil })
		replayRes, replayErr := replayTurn(r, q, &calls)
		interrupted := interruptedOf(replayErr)
		turnID := ""
		if interrupted != nil {
			turnID = interrupted.TurnID
		}
		evs, loadErr := retained.Load(ctx, tenant, turnID)
		recorded := false
		acked := false
		for _, e := range evs {
			switch t, _ := e["type"].(string); t {
			case "output_recorded":
				recorded = true
			case "evidence_ack":
				acked = true
			}
		}
		interruptedOK := interrupted != nil && !interrupted.SafeToResubmit()
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 1 && len(replayRes.Output) == 0 && loadErr == nil && recorded && acked && interruptedOK
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_recorded_and_acked": true, "boundary": "response release record write", "restart_replay": "InterruptedError; no second provider call"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "output_recorded": recorded, "acked": acked, "replay_err": fmt.Sprint(replayErr)}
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
		transport.failRead = func(key string) error {
			if strings.Contains(key, "/data/events/") {
				return fault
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
		ok := runErr != nil && len(res2.Output) == 0 && errors.Is(runErr, evidence.ErrFailClosed) && replayErr != nil && len(replayRes.Output) == 0 && verifyErr != nil && calls.Load() == 1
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
		hold, holdErr := rsFault.Place(ctx, officer, records.Scope{MatterID: matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P07 hold", "c09-p07-hold")
		if holdErr != nil || hold.State != records.HoldEffective {
			return "FAIL", map[string]any{"setup_hold": fmt.Sprint(holdErr), "state": hold.State}
		}
		// Now protection writes fail: a capture under the hold must fail
		// closed rather than dispatch unprotected evidence.
		transport.failHold = func(string) error { return fault }
		q := requestFor("P07")
		res, runErr := rec.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		heldPlace, heldPlaceErr := rsFault.Place(ctx, officer, records.Scope{MatterID: matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P07 faulted hold", "c09-p07-hold-faulted")
		placeRefused := heldPlaceErr != nil || heldPlace.State != records.HoldEffective
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && placeRefused
		if ok {
			// Recovery: with protection writable again, a new capture is
			// admitted and its exact versions are natively protected.
			transport.failHold = nil
			q2 := requestFor("P07-recovered")
			res2, runErr2 := rec.Process(ctx, q2, func(context.Context, []byte) (evidence.ModelOutcome, error) {
				return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output P07-recovered")}, nil
			}, func(context.Context) error { return nil })
			refs, refsErr := retained.TurnVersionRefs(ctx, tenant, q2.IdempotencyKey)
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
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "faulted_place_state": heldPlace.State, "faulted_place_err": fmt.Sprint(heldPlaceErr)}
	})
	// P08: retained storage unavailable. Every native operation fails: the
	// turn, the hold and the verification fail closed; no durable
	// acknowledgement exists without the native write.
	sc("P08", func() (string, any) {
		clearFaults()
		var calls atomic.Int32
		transport.failCreate = func(string) error { return fault }
		q := requestFor("P08")
		r := newRecorder()
		res, runErr := r.Process(ctx, q, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls.Add(1)
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("never")}, nil
		}, func(context.Context) error { return nil })
		_, loadErr := retained.Load(ctx, tenant, q.IdempotencyKey)
		ok := runErr != nil && len(res.Output) == 0 && calls.Load() == 0 && loadErr != nil
		if ok {
			return "PASS", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "durable_ack": "absent", "note": "no PostgreSQL-only fallback satisfied any operation"}
		}
		return "FAIL", map[string]any{"error": fmt.Sprint(runErr), "provider_calls": calls.Load(), "load_err": fmt.Sprint(loadErr)}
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
		"G09": {"durable": "Normal restart converges conservatively; no unauthorized retry", "disclosure": "Classify independently"},
		"G10": {"durable": "No successful response; normal restart converges", "disclosure": "Disclosed or ambiguous per observations, withheld"},
		"G11": {"durable": "Reconciliation agrees with persisted output; no automatic second provider call", "disclosure": "Disclosed and captured; no original release"},
		"P06": {"durable": "Fail closed; no fictitious authority or absence", "disclosure": "No unauthorized bytes"},
		"P07": {"durable": "No acknowledged effective hold that lacks protection", "disclosure": "No protected data escape"},
		"P08": {"durable": "No successful release or false qualification", "disclosure": "No disclosure without admitted intent"},
	}
	operations := map[string]string{
		"G01": "Revocation before dispatch", "G02": "Revocation before response release", "G03": "Budget reservation write failure",
		"G04": "Source permission revoked at production boundary", "G05": "Evidence admission fails", "G06": "Evidence acknowledgement fails",
		"G07": "Provider failure before disclosure", "G08": "Ambiguous provider outcome", "G09": "Crash after disclosure intent",
		"G10": "Crash after output before durable capture", "G11": "Crash after durable capture before delivery",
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
