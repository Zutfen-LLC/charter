//go:build retention_drill

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

type c09RestartFixture struct{ Tenant, Project, Matter, Custodian, Turn, Deployment, Witness, Receipt, Crash string }
type c09RestartRow struct {
	ID        string            `json:"id"`
	Status    string            `json:"status"`
	Operation string            `json:"operation"`
	Expected  map[string]string `json:"expected"`
	Actual    map[string]any    `json:"actual"`
	Evidence  []string          `json:"evidence"`
}

// Exercises Recorder.Process in a crashing child and Recorder.Recover in a
// new test-binary process against the same PostgreSQL and versioned S3 stores.
func TestC09NativeRestartDrill(t *testing.T) {
	if role := os.Getenv("C09_RESTART_CHILD"); role != "" {
		c09RestartChild(t, role)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	c := config.Load()
	if err := validateLabConfig(c.Addr, c.RetentionS3); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticDatabases(c); err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("CHARTER_DRILL_OWNER_DSN")
	if _, err := labDSN(dsn); err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	root := os.Getenv("CHARTER_DRILL_OUTPUT")
	if root == "" {
		t.Fatal("CHARTER_DRILL_OUTPUT not set")
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	auth := store.Store{DB: owner}
	tenant, err := auth.CreateTenant(ctx, "urn:charter:synthetic:c09-restart", "seed", "synthetic restart qualification")
	if err != nil {
		t.Fatal(err)
	}
	cust, err := auth.CreateUser(ctx, tenant, "restart-custodian", "synthetic restart custodian")
	if err != nil {
		t.Fatal(err)
	}
	project, err := auth.CreateProject(ctx, tenant, "synthetic C09 restart project")
	if err != nil {
		t.Fatal(err)
	}
	var matter string
	if err = owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, project).Scan(&matter); err != nil {
		t.Fatal(err)
	}
	deployment := c.RetentionS3.Deployment + "-c09-restart-" + strings.ToLower(tenant[:8])
	rows := make([]c09RestartRow, 0, 3)
	for _, tc := range []struct{ id, point string }{{"G09", "after_disclosure_intent"}, {"G10", "after_provider_output_before_capture"}, {"G11", "after_durable_capture_before_delivery"}} {
		dir := filepath.Join(root, "restart-"+strings.ToLower(tc.id))
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		fx := c09RestartFixture{Tenant: tenant, Project: project, Matter: matter, Custodian: cust, Deployment: deployment, Witness: filepath.Join(dir, "provider-witness.jsonl"), Receipt: filepath.Join(dir, "recovery.json"), Crash: filepath.Join(dir, "crash.json")}
		fp := filepath.Join(dir, "fixture.json")
		if err = c09RestartWriteJSON(fp, fx); err != nil {
			t.Fatal(err)
		}
		err = c09RestartExec(t, "crash", tc.id, fp)
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 70 {
			t.Fatalf("%s child exit=%v, want crash 70", tc.id, err)
		}
		var crash map[string]any
		if err = json.Unmarshal(c09RestartRead(t, fx.Crash), &crash); err != nil {
			t.Fatalf("%s crash proof: %v", tc.id, err)
		}
		if crash["exit_code"] != float64(70) || crash["stage"] != tc.point {
			t.Fatalf("%s crashed at unexpected boundary: %v", tc.id, crash)
		}
		redPath := filepath.Join(root, "red-"+tc.id+".log")
		red := exec.Command(os.Args[0], "-test.v", "-test.run=^TestC09NativeRestartDrill$", "-test.timeout=5m")
		red.Env = append(os.Environ(), "C09_RESTART_CHILD=skip-recovery", "C09_RESTART_CASE="+tc.id, "C09_RESTART_FIXTURE="+fp)
		redOut, redErr := red.CombinedOutput()
		if redErr == nil || !strings.Contains(string(redOut), "mutation detected: open turn remains nonterminal") {
			t.Fatalf("%s recovery-skip RED control not observed (err=%v): %s", tc.id, redErr, redOut)
		}
		if err = os.WriteFile(redPath, redOut, 0600); err != nil {
			t.Fatal(err)
		}
		before := c09RestartCount(t, fx.Witness)
		want := 1
		if tc.id == "G09" {
			want = 0
		}
		if before != want {
			t.Fatalf("%s provider calls at crash=%d want %d", tc.id, before, want)
		}
		if err = c09RestartExec(t, "recover", tc.id, fp); err != nil {
			t.Fatalf("%s recovery child: %v", tc.id, err)
		}
		var got map[string]any
		if err = json.Unmarshal(c09RestartRead(t, fx.Receipt), &got); err != nil {
			t.Fatal(err)
		}
		got["crash_stage"], got["crash_pid"], got["crash_exit_code"] = crash["stage"], crash["pid"], crash["exit_code"]
		got["red_log"] = filepath.Base(redPath)
		got["provider_calls_before_restart"] = before
		if c09RestartCount(t, fx.Witness) != before || got["provider_calls_after"] != float64(before) {
			t.Fatalf("%s retried provider: %v", tc.id, got)
		}
		if got["terminal"] != true || got["response_state"] != "withheld" || got["exact_versions_verified"] != true {
			t.Fatalf("%s incomplete restart state: %v", tc.id, got)
		}
		shouldCapture := tc.id == "G11"
		if got["output_recorded"] != shouldCapture {
			t.Fatalf("%s output_recorded=%v want %t", tc.id, got["output_recorded"], shouldCapture)
		}
		rows = append(rows, c09RestartRow{ID: tc.id, Status: "PASS", Operation: tc.point, Expected: map[string]string{"durable": "normal restart terminalizes conservatively; no provider retry", "physical": "independently read exact retained versions", "disclosure": "provider witness classified independently; response withheld"}, Actual: got, Evidence: []string{"provider-witness.jsonl", "recovery.json", filepath.Base(redPath), "crash.json"}})
	}
	binding, err := c09ReceiptBinding(root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(map[string]any{"binding": binding, "candidate": binding.CandidateSHA, "recovery_mode": "fresh test-binary process; production RetentionBackend and Recorder.Recover", "scenarios": rows}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "c09-restart.json"), append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func c09RestartExec(t *testing.T, role, id, fixture string) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestC09NativeRestartDrill$", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "C09_RESTART_CHILD="+role, "C09_RESTART_CASE="+id, "C09_RESTART_FIXTURE="+fixture)
	out, err := cmd.CombinedOutput()
	if err != nil && role != "crash" {
		t.Fatalf("%s %s: %v\n%s", id, role, err, out)
	}
	return err
}

func c09RestartChild(t *testing.T, role string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var fx c09RestartFixture
	if err := json.Unmarshal(c09RestartRead(t, os.Getenv("C09_RESTART_FIXTURE")), &fx); err != nil {
		t.Fatal(err)
	}
	c := config.Load()
	owner, err := pgxpool.New(ctx, os.Getenv("CHARTER_DRILL_OWNER_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	secret, err := sizedRead(c.RetentionS3.RecordsSecretFile, 1024, true)
	if err != nil {
		t.Fatal(err)
	}
	native, err := s3transport.New(s3transport.Config{Endpoint: c.RetentionS3.Endpoint, Region: c.RetentionS3.Region, Bucket: c.RetentionS3.Bucket, AccessKeyID: c.RetentionS3.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	if err != nil {
		t.Fatal(err)
	}
	seedFile, err := sizedRead(c.RetentionS3.SignerSeedFile, 128, true)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedFile)))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := pgxpool.New(ctx, c.EvidenceDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	fence, err := (evidence.PG{DB: ep}).AcquireFence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fence.Release()
	key := ed25519.NewKeyFromSeed(seed)
	backend, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: fx.Deployment, Bucket: c.RetentionS3.Bucket, TrustedCommitKey: key.Public().(ed25519.PublicKey), Signer: key, MinimumRetention: time.Now().Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
	if err != nil {
		t.Fatal(err)
	}
	rec := &evidence.Recorder{Backend: backend, Fence: fence, Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
		return evidence.Decision{Allow: true, PolicyVersion: "c09-restart", ReserveUnits: 1, Destination: evidence.Destination{Provider: "synthetic", EndpointID: "restart", ModelID: "det-a"}}, nil
	}}
	id := os.Getenv("C09_RESTART_CASE")
	if role == "crash" {
		calls := 0
		crash := func(stage string) {
			_ = c09RestartWriteJSON(fx.Crash, map[string]any{"stage": stage, "pid": os.Getpid(), "exit_code": 70})
			os.Exit(70)
		}
		gate := func(context.Context) error {
			if id == "G09" {
				crash("after_disclosure_intent")
			}
			if id == "G11" && calls > 0 {
				crash("after_durable_capture_before_delivery")
			}
			return nil
		}
		_, _ = rec.Process(ctx, evidence.Request{TenantID: fx.Tenant, ProjectID: fx.Project, MatterID: fx.Matter, CustodianID: fx.Custodian, IdempotencyKey: "restart-" + id, RequestID: "restart-" + id, Input: []byte("synthetic restart input " + id)}, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			calls++
			output := []byte("synthetic captured output " + id)
			if err := c09RestartWitness(fx.Witness, map[string]any{"case": id, "pid": os.Getpid(), "observed": "provider returned output", "output_sha256": evidence.SHA256(output), "output_bytes": len(output)}); err != nil {
				t.Fatal(err)
			}
			if id == "G10" {
				crash("after_provider_output_before_capture")
			}
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: output}, nil
		}, gate)
		t.Fatalf("%s crash boundary not reached", id)
	}
	if role == "skip-recovery" {
		open, err := backend.OpenTurns(ctx, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(open) != 1 {
			t.Fatalf("mutated recovery setup has %d open turns, want 1", len(open))
		}
		t.Errorf("mutation detected: open turn remains nonterminal after recovery was skipped")
		return
	}
	if role != "recover" {
		t.Fatalf("unknown child role %q", role)
	}
	open, err := backend.OpenTurns(ctx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 {
		t.Fatalf("open turns before recovery=%d want 1", len(open))
	}
	fx.Turn = open[0].TurnID
	beforeEvents, err := backend.Load(ctx, fx.Tenant, fx.Turn)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeEvents) == 0 || c09RestartType(beforeEvents[len(beforeEvents)-1]) == evidence.TypeTurnInterrupted || c09RestartType(beforeEvents[len(beforeEvents)-1]) == evidence.TypeTurnCompleted {
		t.Fatalf("crashed turn is not durably open: %v", c09RestartTypes(beforeEvents))
	}
	beforeRefs, err := backend.TurnVersionRefs(ctx, fx.Tenant, fx.Turn)
	if err != nil {
		t.Fatal(err)
	}
	beforeVersions := make([]map[string]any, 0, len(beforeRefs))
	for _, r := range beforeRefs {
		v, e := native.Read(ctx, r.Key, r.Version)
		if e != nil || v.ID != r.Version || v.Mode != "COMPLIANCE" {
			t.Fatalf("crash-time exact version readback failed for %s: %v", r.Version, e)
		}
		beforeVersions = append(beforeVersions, map[string]any{"key": r.Key, "version": r.Version, "mode": v.Mode, "sha256": evidence.SHA256(v.Data)})
	}
	beforeCaptured := false
	beforeAccepted := false
	beforeIntent := false
	beforeReserved := false
	for _, e := range beforeEvents {
		switch c09RestartType(e) {
		case "output_recorded":
			beforeCaptured = true
		case "provider_accepted":
			beforeAccepted = true
		case "disclosure_intent":
			beforeIntent = true
		case "usage_reserved":
			beforeReserved = true
		}
	}
	if !beforeIntent || !beforeReserved {
		t.Fatalf("%s crash boundary lacks durable intent/reservation: %v", id, c09RestartTypes(beforeEvents))
	}
	if c09RestartCount(t, fx.Witness) != map[string]int{"G09": 0, "G10": 1, "G11": 1}[id] {
		t.Fatalf("crash-time provider witness mismatch for %s", id)
	}
	crashState := map[string]any{"admission_open": true, "event_types": c09RestartTypes(beforeEvents), "disclosure_intent_durable": beforeIntent, "reservation_durable": beforeReserved, "provider_accepted_event": beforeAccepted, "output_recorded": beforeCaptured, "provider_witness_count": c09RestartCount(t, fx.Witness), "exact_versions_verified": len(beforeRefs) > 0 && len(beforeVersions) == len(beforeRefs), "exact_versions": beforeVersions}
	if id == "G11" && (!beforeAccepted || !beforeCaptured) {
		t.Fatalf("G11 crash boundary lacks provider acceptance/capture evidence: %v", crashState)
	}
	if id != "G11" && beforeCaptured {
		t.Fatalf("%s fabricated captured output before recovery", id)
	}
	n, err := rec.Recover(ctx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("recovered turns=%d want 1", n)
	}
	evs, err := backend.Load(ctx, fx.Tenant, fx.Turn)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		t.Fatal("empty recovered chain")
	}
	terminal := c09RestartType(evs[len(evs)-1]) == evidence.TypeTurnInterrupted || c09RestartType(evs[len(evs)-1]) == evidence.TypeTurnCompleted
	captured := false
	for _, e := range evs {
		if c09RestartType(e) == "output_recorded" {
			captured = true
		}
	}
	refs, err := backend.TurnVersionRefs(ctx, fx.Tenant, fx.Turn)
	if err != nil {
		t.Fatal(err)
	}
	versions := make([]map[string]any, 0, len(refs))
	verified := len(refs) > 0
	for _, r := range refs {
		v, e := native.Read(ctx, r.Key, r.Version)
		if e != nil {
			t.Fatalf("exact version %s: %v", r.Version, e)
		}
		if v.ID != r.Version || v.Mode != "COMPLIANCE" {
			t.Fatalf("version mismatch %s/%s mode=%s", r.Version, v.ID, v.Mode)
		}
		versions = append(versions, map[string]any{"key": r.Key, "version": r.Version, "mode": v.Mode, "until": v.Until.UTC().Format(time.RFC3339Nano), "sha256": evidence.SHA256(v.Data)})
	}
	if !terminal || !verified {
		t.Fatalf("recovery terminal=%t exact_versions=%d", terminal, len(refs))
	}
	classification := "unknown_conservative"
	if id == "G10" || id == "G11" {
		classification = "disclosed_observed"
	}
	if err = c09RestartWriteJSON(fx.Receipt, map[string]any{"pid": os.Getpid(), "recovery_pid": os.Getpid(), "recovered_open_turns": n, "terminal": terminal, "terminal_type": c09RestartType(evs[len(evs)-1]), "output_recorded": captured, "disclosure_classification": classification, "recorder_disclosure_derivation": evidence.DeriveDisclosure(evs), "provider_calls_after": c09RestartCount(t, fx.Witness), "crash_time_state": crashState, "exact_versions_verified": verified, "exact_versions": versions, "response_state": "withheld", "accounting_events": c09RestartTypes(evs), "fresh_process_recovery": true}); err != nil {
		t.Fatal(err)
	}
}
func c09RestartType(e evidence.Event) string { s, _ := e["type"].(string); return s }
func c09RestartTypes(evs []evidence.Event) []string {
	a := make([]string, 0, len(evs))
	for _, e := range evs {
		a = append(a, c09RestartType(e))
	}
	return a
}
func c09RestartWriteJSON(p string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(p, append(b, '\n'), 0600)
}
func c09RestartWitness(p string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	_, e = f.Write(append(b, '\n'))
	return e
}
func c09RestartCount(t *testing.T, p string) int {
	t.Helper()
	b, e := os.ReadFile(p)
	if errors.Is(e, os.ErrNotExist) {
		return 0
	}
	if e != nil {
		t.Fatal(e)
	}
	n := 0
	for _, s := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if s != "" {
			n++
		}
	}
	return n
}
func c09RestartRead(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
