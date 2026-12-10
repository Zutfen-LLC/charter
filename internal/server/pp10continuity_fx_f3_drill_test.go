//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-PHASE2-PENDING", fxF3Row})
}

const (
	fxF3Unavailable = "{\"error\":\"unavailable\"}\n"
	fxF3TenantLock  = "SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE"
	fxF3Recheck     = "SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))"
	fxF3Advance     = "UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3"
	fxF3Ack         = "UPDATE synthetic_authority_position SET acked_position=$2, acked_digest=$3"
)

func fxF3Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fxF3Receipt(t *testing.T, label string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	fxF3Must(t, err)
	t.Logf("FX_F3 %s %s", label, raw)
}

type fxF3Resource struct {
	Scope    string `json:"scope"`
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
}

type fxF3Lifecycle struct {
	Version               string          `json:"version"`
	Attempt               string          `json:"attempt"`
	Producer              string          `json:"producer_sha"`
	Row                   string          `json:"row"`
	Resources             []*fxF3Resource `json:"resources"`
	CleanupOK             bool            `json:"cleanup_ok"`
	CleanupProven         bool            `json:"cleanup_proven"`
	TestFailed            bool            `json:"test_failed"`
	ControllerObligations []string        `json:"controller_obligations"`
	next                  int
}

func fxF3NewLifecycle(t *testing.T, r *drillRig) *fxF3Lifecycle {
	t.Helper()
	var id [12]byte
	_, err := rand.Read(id[:])
	fxF3Must(t, err)
	life := &fxF3Lifecycle{
		Version: "fx-f3-go-lifecycle-v1", Attempt: hex.EncodeToString(id[:]), Row: "Q-FX-PHASE2-PENDING",
		Producer: os.Getenv("PP10_PRODUCER_SHA"), Resources: []*fxF3Resource{},
	}
	// Register first, so this report runs last and includes partial setup.
	// Files in out/ are retained evidence, not disposable fixture resources.
	t.Cleanup(func() {
		life.CleanupOK = true
		for _, r := range life.Resources {
			if r.Status != "cleaned" {
				life.CleanupOK = false
			}
		}
		// Test-side lifecycle bookkeeping only: the controller proves
		// runtime cleanup per execution/SOP-fx-run.md.
		life.CleanupProven = false
		life.TestFailed = t.Failed()
		life.ControllerObligations = []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"}
		raw, err := json.MarshalIndent(life, "", "  ")
		if err == nil {
			err = os.WriteFile(filepath.Join(filepath.Dir(r.results), "fx-f3-cleanup.json"), append(raw, '\n'), 0o600)
		}
		if err != nil || !life.CleanupOK {
			t.Errorf("F3 process-owned cleanup contract failed: cleanup_ok=%t artifact_error=%v", life.CleanupOK, err)
		}
	})
	return life
}

// Only the serial test/cleanup goroutine registers resources. Each callback
// closes over the specific acquired object, never a shared prefix census.
func (l *fxF3Lifecycle) own(t *testing.T, kind, id string, cleanup func() error) {
	t.Helper()
	entry := &fxF3Resource{Scope: t.Name(), Kind: kind, Identity: id, Status: "pending"}
	l.Resources = append(l.Resources, entry)
	t.Cleanup(func() {
		if err := cleanup(); err != nil {
			entry.Status, entry.Error = "failed", err.Error()
			t.Errorf("F3 cleanup of %s %s: %v", kind, id, err)
		} else {
			entry.Status = "cleaned"
		}
		fxF3Receipt(t, "process cleanup", entry)
	})
}

func (l *fxF3Lifecycle) fixtureID() string {
	l.next++
	return fmt.Sprintf("%s_%d", l.Attempt, l.next)
}

// DDL runs in a case-local transaction. Register an exact inverse after
// each successful CREATE, before COMMIT can make it durable (or lose ACK).
func (l *fxF3Lifecycle) ddl(t *testing.T, db *pgxpool.Pool, kind, id, drop, absent string, args ...any) {
	t.Helper()
	l.own(t, kind, id, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, dropErr := db.Exec(ctx, drop)
		var gone bool
		err := db.QueryRow(ctx, absent, args...).Scan(&gone)
		if err == nil && !gone {
			err = errors.New("owned object is still present")
		}
		return errors.Join(dropErr, err)
	})
}

type fxF3Request struct {
	result   chan *httptest.ResponseRecorder
	done     chan struct{}
	taken    bool
	response *httptest.ResponseRecorder
}

type fxF3RequestKey struct{}
type fxF3RequestBinding struct{ Actor, Method, Path string }

func fxF3Launch(ctx context.Context, f *membershipHTTP, actor, method, path string, finish func()) *fxF3Request {
	ctx = context.WithValue(ctx, fxF3RequestKey{}, fxF3RequestBinding{actor, method, path})
	w := &fxF3Request{result: make(chan *httptest.ResponseRecorder, 1), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		rec := func() *httptest.ResponseRecorder {
			if finish != nil {
				defer finish()
			}
			return f.send(ctx, actor, method, path, "")
		}()
		w.result <- rec
	}()
	return w
}

// Only the test goroutine owns the response. Sampling after a waiter error
// or during cleanup never reads the channel twice.
func (w *fxF3Request) poll() *httptest.ResponseRecorder {
	if !w.taken {
		select {
		case w.response = <-w.result:
			w.taken = true
		default:
		}
	}
	return w.response
}

func (w *fxF3Request) receive(ctx context.Context) (*httptest.ResponseRecorder, error) {
	if r := w.poll(); r != nil {
		return r, ctx.Err()
	}
	select {
	case w.response = <-w.result:
		w.taken = true
	case <-w.done:
	case <-ctx.Done():
	}
	if r := w.poll(); r != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		return r, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("HTTP worker finished without a response")
}

type fxF3Backend struct {
	PID       uint32
	App, Role string
}

type fxF3Park struct {
	Worker, Blocker            fxF3Backend
	Query, WaitType, WaitEvent string
	BlockingPIDs               []int32
	ObservedAt                 time.Time
	MatchedGrantedAdvisoryTag  bool
	WorkerSessions             int
	BlockerSessions            int
}

type fxF3ParkResult struct {
	Parked          *fxF3Park
	AlreadyReturned *httptest.ResponseRecorder
}

// There are two success outcomes, not two ways to qualify the race. Only
// Parked qualifies. A response found even on an error path goes to the owner.
func fxF3WaitPark(ctx context.Context, db *pgxpool.Pool, w *fxF3Request, workerDone <-chan struct{}, worker, blocker fxF3Backend, query, event string) (out fxF3ParkResult, err error) {
	poll := func() bool {
		if w != nil {
			out.AlreadyReturned = w.poll()
		}
		return out.AlreadyReturned != nil
	}
	defer func() {
		if poll() {
			out.Parked = nil
		}
	}()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if poll() {
			return out, nil
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		p := fxF3Park{Worker: worker, Blocker: blocker}
		var app, role, state, blockerApp, blockerRole string
		var workerCount, blockerCount int
		var exactAdvisoryPair bool
		err := db.QueryRow(ctx, `SELECT a.application_name, a.usename, a.state, a.query,
			coalesce(a.wait_event_type,''), coalesce(a.wait_event,''), pg_blocking_pids(a.pid),
			b.application_name,b.usename,clock_timestamp(),
			(SELECT count(*) FROM pg_stat_activity WHERE application_name=$3),
			(SELECT count(*) FROM pg_stat_activity WHERE application_name=$4),
			EXISTS (SELECT FROM pg_locks w JOIN pg_locks h
				ON w.database=h.database AND w.classid=h.classid AND w.objid=h.objid AND w.objsubid=h.objsubid
				WHERE w.pid=a.pid AND h.pid=b.pid AND w.locktype='advisory' AND h.locktype='advisory'
				AND NOT w.granted AND h.granted AND w.mode='ExclusiveLock' AND h.mode='ExclusiveLock')
			FROM pg_stat_activity a CROSS JOIN pg_stat_activity b WHERE a.pid=$1 AND b.pid=$2
				AND a.datname=current_database() AND b.datname=current_database()
				AND a.backend_type='client backend' AND b.backend_type='client backend'`,
			int32(worker.PID), int32(blocker.PID), worker.App, blocker.App).
			Scan(&app, &role, &state, &p.Query, &p.WaitType, &p.WaitEvent, &p.BlockingPIDs, &blockerApp, &blockerRole,
				&p.ObservedAt, &workerCount, &blockerCount, &exactAdvisoryPair)
		if err != nil {
			return out, fmt.Errorf("observe wait: %w", err)
		}
		if worker.PID == blocker.PID || app != worker.App || role != worker.Role ||
			blockerApp != blocker.App || blockerRole != blocker.Role || workerCount != 1 || blockerCount != 1 {
			return out, fmt.Errorf("lost or ambiguous wait identity: %+v/%+v counts=%d/%d", worker, blocker, workerCount, blockerCount)
		}
		if state == "active" && p.WaitType == "Lock" && p.Query == query &&
			(event == "" || p.WaitEvent == event) && (event != "" || p.WaitEvent != "advisory") {
			if len(p.BlockingPIDs) != 1 || p.BlockingPIDs[0] != int32(blocker.PID) {
				return out, fmt.Errorf("wrong blocker for %s: %v (want %d)", app, p.BlockingPIDs, blocker.PID)
			}
			if event == "advisory" && !exactAdvisoryPair {
				return out, fmt.Errorf("%s lacks matching waiting and granted advisory lock tags", app)
			}
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			p.MatchedGrantedAdvisoryTag = exactAdvisoryPair
			p.WorkerSessions, p.BlockerSessions = workerCount, blockerCount
			out.Parked = &p
			return out, nil
		}
		select {
		case <-workerDone:
			if poll() {
				return out, nil
			}
			return out, errors.New("worker finished before verified park")
		case <-ctx.Done():
			return out, ctx.Err()
		case <-tick.C:
		}
	}
}

func fxF3Body(r *httptest.ResponseRecorder, status int, exact string) bool {
	if r == nil {
		return false
	}
	sent := r.Result()
	return sent.StatusCode == status && r.Body.String() == exact && len(sent.Trailer) == 0 &&
		reflect.DeepEqual(sent.Header, fxF3PublicHeaders())
}

// Exact public headers also rule out disclosures in unexpected names,
// values, duplicates, or trailers, without guessing the vocabulary of a leak.
func fxF3PublicHeaders() http.Header {
	return http.Header{
		"Cache-Control":          {"no-store"},
		"Content-Type":           {"application/json"},
		"X-Content-Type-Options": {"nosniff"},
	}
}

func fxF3Response(t *testing.T, label string, r *httptest.ResponseRecorder) {
	t.Helper()
	if r != nil {
		sent := r.Result()
		fxF3Receipt(t, label, struct {
			Code            int
			Header, Trailer http.Header
			Body            string
		}{sent.StatusCode, sent.Header, sent.Trailer, r.Body.String()})
	}
}

func fxF3RequirePark(t *testing.T, ctx context.Context, db *pgxpool.Pool, label string, w *fxF3Request, done <-chan struct{}, worker, blocker fxF3Backend, sql, event string) {
	t.Helper()
	out, err := fxF3WaitPark(ctx, db, w, done, worker, blocker, sql, event)
	if out.AlreadyReturned != nil {
		fxF3Response(t, label+" already_returned", out.AlreadyReturned)
		if !fxF3Body(out.AlreadyReturned, 503, fxF3Unavailable) {
			t.Fatalf("%s: non-qualifying early response with unexpected status/body/cache (observation error %v)", label, err)
		}
		t.Fatalf("%s: exact early sanitized 503 retained, but no qualifying park (observation error %v)", label, err)
	}
	fxF3Must(t, err)
	if out.Parked == nil {
		t.Fatal("missing park outcome")
	}
	fxF3Receipt(t, label, out.Parked)
}

type fxF3SQL struct {
	PID                           uint32
	Query, Tag, SQLState, Message string
	Tenant, Target                string
	Failed                        bool
	Request                       fxF3RequestBinding
}
type fxF3Trace struct {
	mu        sync.Mutex
	entries   []fxF3SQL
	wire      net.Conn
	txPID     uint32
	txRequest fxF3RequestBinding
}
type fxF3TraceKey struct{}

func (tr *fxF3Trace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	entry := fxF3SQL{PID: conn.PgConn().PID(), Query: d.SQL}
	entry.Request, _ = ctx.Value(fxF3RequestKey{}).(fxF3RequestBinding)
	tr.mu.Lock()
	tr.wire = conn.PgConn().Conn()
	// The product uses a background context for deferred rollback. Bind
	// that SQL to the measured request's traced BEGIN on the same backend.
	if entry.Request == (fxF3RequestBinding{}) && d.SQL == "rollback" && tr.txPID == entry.PID {
		entry.Request = tr.txRequest
	}
	tr.mu.Unlock()
	if len(d.Args) > 0 && (d.SQL == fxF3Advance || d.SQL == fxF3TenantLock || d.SQL == fxF3Recheck ||
		strings.HasPrefix(d.SQL, "SELECT jsonb_build_object(")) {
		entry.Tenant, _ = d.Args[0].(string)
	}
	if len(d.Args) == 2 && strings.HasPrefix(d.SQL, "SELECT jsonb_build_object(") {
		entry.Target, _ = d.Args[1].(string)
	}
	return context.WithValue(ctx, fxF3TraceKey{}, entry)
}
func (tr *fxF3Trace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	entry, _ := ctx.Value(fxF3TraceKey{}).(fxF3SQL)
	var e *pgconn.PgError
	if errors.As(d.Err, &e) {
		entry.SQLState, entry.Message = e.Code, e.Message
	}
	entry.Tag, entry.Failed = d.CommandTag.String(), d.Err != nil
	tr.mu.Lock()
	defer tr.mu.Unlock()
	switch {
	case entry.Query == "begin" && entry.Tag == "BEGIN":
		tr.txPID, tr.txRequest = entry.PID, entry.Request
	case entry.Query == "commit" || entry.Query == "rollback":
		tr.txPID, tr.txRequest = 0, fxF3RequestBinding{}
	}
	tr.entries = append(tr.entries, entry)
}

func (tr *fxF3Trace) snapshot() []fxF3SQL {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return append([]fxF3SQL(nil), tr.entries...)
}

func (tr *fxF3Trace) reset() {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.entries = nil
}

func (tr *fxF3Trace) interrupt() {
	tr.mu.Lock()
	wire := tr.wire
	tr.mu.Unlock()
	if wire != nil {
		_ = wire.SetDeadline(time.Now())
		_ = wire.Close()
	}
}

func fxF3AReadback(t *testing.T, trace []fxF3SQL, backend fxF3Backend, tenant string, target fxF3Target, request fxF3RequestBinding) {
	t.Helper()
	fxF3Receipt(t, "original A SQL receipt through post-commit readback", trace)
	advance, commit, readback := -1, -1, -1
	for i, q := range trace {
		if q.PID != backend.PID || q.Request != request || q.Failed {
			t.Fatalf("A lost its original request/backend identity or SQL failed at %+v", q)
		}
		switch {
		case q.Query == fxF3Advance && q.Tag == "UPDATE 1":
			if advance != -1 || q.Tenant != tenant {
				t.Fatal("A advanced more than once or on the wrong tenant")
			}
			advance = i
		case advance >= 0 && q.Query == "commit" && q.Tag == "COMMIT":
			if commit != -1 {
				t.Fatal("A committed more than once after advancing")
			}
			commit = i
		case commit >= 0 && strings.HasPrefix(q.Query, "SELECT jsonb_build_object(") &&
			strings.HasSuffix(q.Query, " FROM "+target.table+" WHERE tenant_id=$1 AND id=$2") && q.Tag == "SELECT 1":
			if readback != -1 || q.Tenant != tenant || q.Target != target.id {
				t.Fatal("A read the committed target more than once or used a different row")
			}
			readback = i
		}
	}
	if advance < 0 || commit <= advance || readback <= commit {
		t.Fatal("A's original backend did not prove position advance, commit and committed target readback")
	}
}

func fxF3OpenPool(t *testing.T, ctx context.Context, life *fxF3Lifecycle, cfg *pgxpool.Config, observer *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	fxF3Must(t, err)
	app := cfg.ConnConfig.RuntimeParams["application_name"]
	id := cfg.ConnConfig.User + "/" + app
	life.own(t, "postgres_pool", id, func() error {
		done := make(chan struct{})
		go func() { defer close(done); pool.Close() }()
		// pgx may spend fifteen seconds finishing socket cleanup.
		timer := time.NewTimer(16 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			return errors.New("pool did not close")
		}
		if observer == nil {
			return nil
		}
		ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			var gone bool
			err := observer.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_stat_activity
				WHERE application_name=$1 AND usename=$2 AND datname=current_database())`, app, cfg.ConnConfig.User).Scan(&gone)
			if err != nil || gone {
				return err
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				return fmt.Errorf("owned pool still has live sessions: %w", ctx.Err())
			}
		}
	})
	return pool
}

func fxF3Pool(t *testing.T, life *fxF3Lifecycle, base, observer *pgxpool.Pool, app string, trace *fxF3Trace) (*pgxpool.Pool, fxF3Backend) {
	t.Helper()
	cfg := base.Config()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	if trace != nil {
		cfg.ConnConfig.Tracer = trace
	}
	var pinned atomic.Uint32
	prepare := cfg.PrepareConn
	cfg.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		if want, got := pinned.Load(), conn.PgConn().PID(); want != 0 && got != want {
			return false, fmt.Errorf("dedicated backend changed from %d to %d", want, got)
		}
		if prepare != nil {
			return prepare(ctx, conn)
		}
		return true, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool := fxF3OpenPool(t, ctx, life, cfg, observer)
	id := fxF3Backend{App: app, Role: cfg.ConnConfig.User}
	var gotApp, gotRole, gotSchema string
	fxF3Must(t, pool.QueryRow(ctx, `SELECT pg_backend_pid(),current_setting('application_name'),current_user,current_schema()`).
		Scan(&id.PID, &gotApp, &gotRole, &gotSchema))
	if id.PID == 0 || gotApp != id.App || gotRole != id.Role || gotSchema != cfg.ConnConfig.RuntimeParams["search_path"] {
		t.Fatalf("pool did not bind configured PID/login/schema: %+v", id)
	}
	pinned.Store(id.PID)
	return pool, id
}

func fxF3Stack(t *testing.T, f *membershipHTTP, requestPool *pgxpool.Pool, serving *authority.Client) *membershipHTTP {
	t.Helper()
	clone, service, backend := *f, *f.service, *f.service.Store
	// The ACL observer holds a rows iterator while borrowing a second
	// session. Compose on the multi-connection pool with the same login,
	// endpoint and schema. The constructed stores retain this private
	// service/store pointer, so only this handler switches to requestPool
	// before it can receive its one measured request.
	cfg, measured := f.records.Config().ConnConfig, requestPool.Config().ConnConfig
	if f.records.Config().MaxConns < 2 || cfg.User != measured.User || cfg.Host != measured.Host ||
		cfg.Port != measured.Port || cfg.Database != measured.Database ||
		cfg.RuntimeParams["search_path"] != measured.RuntimeParams["search_path"] {
		t.Fatal("F3 setup and serving pools must bind the same isolated credential/schema")
	}
	backend.DB = f.records
	service.Store = &backend
	clone.service = &service
	gate := records.NewAuthorityGate(serving)
	ctx, stop := context.WithTimeout(f.ctx, 15*time.Second)
	defer stop()
	drillStartup(t, gate, ctx)
	clone.h, _ = drillGatedStack(t, ctx, &clone, gate)
	backend.DB, clone.records = requestPool, requestPool
	return &clone
}

func fxF3Role(t *testing.T, ctx context.Context, life *fxF3Lifecycle, db *pgxpool.Pool, login, password string, grants ...string) {
	t.Helper()
	role := pgx.Identifier{login}.Sanitize()
	tx, err := db.Begin(ctx)
	fxF3Must(t, err)
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatalf("F3 could not create owned role %s", login)
	}
	life.own(t, "postgres_login", login, func() error {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		var exists bool
		const lookup = "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=$1)"
		err := db.QueryRow(ctx, lookup, login).Scan(&exists)
		if err != nil || !exists {
			return err
		}
		_, ownedErr := db.Exec(ctx, "DROP OWNED BY "+role)
		_, dropErr := db.Exec(ctx, "DROP ROLE "+role)
		err = db.QueryRow(ctx, lookup, login).Scan(&exists)
		if err == nil && exists {
			err = errors.New("owned login still exists")
		}
		return errors.Join(ownedErr, dropErr, err)
	})
	for _, q := range grants {
		_, err := tx.Exec(ctx, q)
		fxF3Must(t, err)
	}
	fxF3Must(t, tx.Commit(ctx))
}

func fxF3LoginPool(t *testing.T, ctx context.Context, life *fxF3Lifecycle, base, observer *pgxpool.Pool, login, password, app string) *pgxpool.Pool {
	t.Helper()
	cfg := base.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login, password
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 2, 0, 0
	return fxF3OpenPool(t, ctx, life, cfg, observer)
}

// Seed the same protected-read profile as newReadsHTTP, but own setup here.
// The shared fixture helpers cannot report the exact role/schema on an
// early failure before they return. All F3 provisioning is scoped to this
// fresh schema; standard migration roles are not owned or removed by F3.
func fxF3FixtureData(t *testing.T, life *fxF3Lifecycle, admin *pgxpool.Pool) *membershipHTTP {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 45*time.Second)
	defer stop()
	id := life.fixtureID()
	schema := "charter_test_f3_" + id
	schemaSQL := pgx.Identifier{schema}.Sanitize()
	func() {
		tx, err := admin.Begin(ctx)
		fxF3Must(t, err)
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, "CREATE SCHEMA "+schemaSQL)
		fxF3Must(t, err)
		life.ddl(t, admin, "postgres_schema", schema, "DROP SCHEMA IF EXISTS "+schemaSQL+" CASCADE",
			"SELECT NOT EXISTS (SELECT FROM pg_namespace WHERE nspname=$1)", schema)
		fxF3Must(t, tx.Commit(ctx))
	}()
	cfg := admin.Config()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	owner := fxF3OpenPool(t, ctx, life, cfg, admin)
	_, err := migrate.Up(ctx, owner)
	fxF3Must(t, err)

	recLogin, idLogin := "charter_syn_rec_"+id, "charter_syn_id_"+id
	recRole, idRole := pgx.Identifier{recLogin}.Sanitize(), pgx.Identifier{idLogin}.Sanitize()
	var secret [16]byte
	_, err = rand.Read(secret[:])
	fxF3Must(t, err)
	password := hex.EncodeToString(secret[:])
	fxF3Role(t, ctx, life, owner, recLogin, password,
		"GRANT USAGE ON SCHEMA "+schemaSQL+" TO "+recRole,
		"GRANT charter_synthetic_inspection TO "+recRole)
	fxF3Role(t, ctx, life, owner, idLogin, password,
		"GRANT USAGE ON SCHEMA "+schemaSQL+" TO "+idRole,
		"GRANT SELECT ON tenants, users, identities, tenant_roles TO "+idRole)

	for _, sql := range []string{
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + schemaSQL + " FROM charter_workspace_app, charter_evidence_app",
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + schemaSQL + " FROM charter_workspace_app, charter_evidence_app",
		"UPDATE instance SET deployment_mode='pp10-synthetic-membership'",
		"GRANT SELECT ON instance, schema_migrations, tenants, users, tenant_roles, projects, holds, hold_custodians, matter_hold_epochs, retention_items, retention_policies, tenant_protection, hold_version_claims, disposal_plans TO charter_synthetic_inspection",
		"GRANT INSERT ON holds, hold_custodians, matter_hold_epochs, retention_items, tenant_protection, hold_version_claims, audit_log TO charter_synthetic_inspection",
		"GRANT UPDATE(name) ON tenants TO charter_synthetic_inspection",
		"GRANT UPDATE(state,effective_at,report) ON holds TO charter_synthetic_inspection",
		"GRANT UPDATE(epoch) ON matter_hold_epochs TO charter_synthetic_inspection",
		"GRANT UPDATE(fenced_at) ON tenant_protection TO charter_synthetic_inspection",
		"GRANT UPDATE(state,observed_epoch,pending_since,tombstoned_at) ON retention_items TO charter_synthetic_inspection",
		"GRANT UPDATE(state,verified_at) ON hold_version_claims TO charter_synthetic_inspection",
		"GRANT USAGE ON SEQUENCE audit_log_id_seq TO charter_synthetic_inspection",
		"GRANT SELECT ON synthetic_membership_policies, synthetic_membership_documents, synthetic_membership_requests, synthetic_membership_grants TO charter_synthetic_inspection",
		"GRANT INSERT ON synthetic_membership_requests, synthetic_membership_grants, synthetic_membership_audit TO charter_synthetic_inspection",
		"GRANT UPDATE(revoked_at) ON synthetic_membership_grants TO charter_synthetic_inspection",
		"GRANT USAGE ON SEQUENCE synthetic_membership_audit_id_seq TO charter_synthetic_inspection",
		"GRANT SELECT ON synthetic_read_policies,synthetic_read_requests,synthetic_read_grants,synthetic_read_audit_source TO " + recRole,
		"GRANT INSERT ON synthetic_read_requests,synthetic_read_grants,synthetic_read_decisions TO " + recRole,
		"GRANT UPDATE(revoked_at) ON synthetic_read_grants TO " + recRole,
		"GRANT USAGE ON SEQUENCE synthetic_read_decisions_id_seq TO " + recRole,
	} {
		_, err := owner.Exec(ctx, sql)
		fxF3Must(t, err)
	}
	idp := syntheticidp.New(audience, idpTenant)
	life.own(t, "fixture_idp", idp.Issuer, func() error { idp.Server.Close(); return nil })
	st := &store.Store{DB: owner}
	e := &env{t: t, idp: idp, st: st, users: map[string]string{}}
	f := &membershipHTTP{e: e, ctx: ctx}
	f.records = fxF3LoginPool(t, ctx, life, owner, admin, recLogin, password, schema+"_rec")
	f.identity = fxF3LoginPool(t, ctx, life, owner, admin, idLogin, password, schema+"_id")
	mustID := func(id string, err error) string { fxF3Must(t, err); return id }
	e.tenant = mustID(st.CreateTenant(ctx, idp.Issuer, idpTenant, "tenant-a"))
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		e.users[name] = mustID(st.CreateUser(ctx, e.tenant, "sub-"+name, name))
	}
	e.p1 = mustID(st.CreateProject(ctx, e.tenant, "P1"))
	fxF3Must(t, st.SeedMember(ctx, e.tenant, e.p1, e.users["alice"]))
	for name, role := range map[string]string{"carol": store.RoleTenantAdmin, "dave": store.RoleRecordsOfficer, "erin": store.RoleExportReviewer, "frank": store.RoleOperator} {
		fxF3Must(t, st.SeedRole(ctx, e.tenant, e.users[name], role))
	}
	v, err := oidc.NewVerifier(oidc.Config{Issuer: idp.Issuer, Audience: audience, TenantID: idpTenant, RequiredScope: idp.Scope,
		Keys: &oidc.JWKSFetcher{URL: idp.JWKSURL(), AllowLoopbackHTTP: true}})
	fxF3Must(t, err)
	e.auth = &Auth{Verifier: v, Store: st, Logf: func(string, ...any) {}}
	fxF3Must(t, owner.QueryRow(ctx, "SELECT matter_id::text FROM projects WHERE id=$1", e.p1).Scan(&f.matter))
	f.exec(t, `INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
		VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$4::uuid,$5::uuid,$6::uuid],ARRAY[$7::uuid],90)`,
		e.tenant, e.p1, f.matter, e.users["carol"], e.users["alice"], e.users["erin"], e.users["bob"])
	f.exec(t, `INSERT INTO synthetic_membership_documents(tenant_id,project_id,matter_id,title,body)
		VALUES($1,$2,$3,'fixture title','protected fixture body')`, e.tenant, e.p1, f.matter)
	f.exec(t, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`,
		e.tenant, f.matter, e.users["dave"])
	f.exec(t, `INSERT INTO synthetic_inspection_policy_revisions(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
		VALUES($1,$2,$3,1,0,$4,ARRAY[$5::uuid],ARRAY[$6::uuid],120,'records_desk')`,
		e.tenant, f.matter, e.p1, e.users["carol"], e.users["erin"], e.users["alice"])
	f.exec(t, `INSERT INTO synthetic_read_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
		VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$5::uuid,$6::uuid],ARRAY[$7::uuid],90)`,
		e.tenant, e.p1, f.matter, e.users["dave"], e.users["alice"], e.users["erin"], e.users["bob"])
	f.fixture = &inspectionStorageFixture{turn: evidence.TurnIdentity{TenantID: e.tenant, ProjectID: e.p1, MatterID: f.matter,
		CustodianID: e.users["alice"], TurnID: evidence.NewUUID(), RecordedAt: time.Now().Add(-time.Hour)},
		ref: evidence.VersionRef{Key: "membership-hold-fixture", Version: "v1"}, deadline: time.Now().Add(15 * time.Minute)}
	f.service = &records.Service{Store: &records.Store{DB: f.records}, Backend: f.fixture, Storage: f.fixture, Retained: true, Logf: func(string, ...any) {}}
	f.ctx = context.Background()
	return f
}

func fxF3Fixture(t *testing.T, r *drillRig, life *fxF3Lifecycle, admin *pgxpool.Pool, operator *authority.Client) (*membershipHTTP, *authority.Client, *pp10TransportSwitch, authority.Digest) {
	t.Helper()
	f := fxF3FixtureData(t, life, admin)
	lineage, err := authority.GenerateLineageKey()
	fxF3Must(t, err)
	owner := f.e.st.DB
	var secret [16]byte
	_, err = rand.Read(secret[:])
	fxF3Must(t, err)
	login, password := "charter_syn_f3_"+life.fixtureID(), hex.EncodeToString(secret[:])
	role := pgx.Identifier{login}.Sanitize()
	schema := pgx.Identifier{f.records.Config().ConnConfig.RuntimeParams["search_path"]}.Sanitize()
	setup, stop := context.WithTimeout(f.ctx, 10*time.Second)
	defer stop()
	fxF3Role(t, setup, life, owner, login, password,
		"GRANT charter_synthetic_recovery TO "+role, "GRANT USAGE ON SCHEMA "+schema+" TO "+role)
	guarded := fxF3LoginPool(t, setup, life, owner, admin, login, password, "charter_test_f3_"+login)
	handoffService, err := handoff.NewService(operator, guarded)
	fxF3Must(t, err)
	fxF3Must(t, handoffService.Bootstrap(setup, f.e.tenant, lineage.Digest()))
	sw := &pp10TransportSwitch{delegate: r.transport}
	client := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, sw).WithLineage(lineage)
	f = fxF3Stack(t, f, f.records, client)
	return f, client, sw, lineage.Digest()
}

type fxF3Wire struct {
	req    *http.Request
	raw    []byte
	append authority.AppendRequest
}
type fxF3Delivery struct {
	response *http.Response
	err      error
}

// This transport only intercepts the actual, already signed Phase-2 request.
// No call may pass this transport while the serving credential is held.
type fxF3Hold struct {
	base      http.RoundTripper
	tenant    string
	mu        sync.Mutex
	held      bool
	intent    *fxF3Wire
	terminal  *fxF3Wire
	arrived   chan fxF3Wire
	delivered chan fxF3Delivery
	extra     int
	closeErr  error
	beforeACK func() // runs only on A, after the real response is buffered
}

func (h *fxF3Hold) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.held {
		h.extra++
		h.mu.Unlock()
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("FX F3 serving credential is held")
	}
	if req.URL.Path != "/append" {
		h.mu.Unlock()
		return h.base.RoundTrip(req)
	}
	if req.Body == nil {
		h.mu.Unlock()
		return nil, errors.New("F3 serving append missing its body")
	}
	raw, err := io.ReadAll(req.Body)
	if err := errors.Join(err, req.Body.Close()); err != nil {
		h.mu.Unlock()
		return nil, fmt.Errorf("read original F3 append body: %w", err)
	}
	template := req.Clone(req.Context())
	template.Body = nil
	template.GetBody = nil
	w := fxF3Wire{req: template, raw: raw}
	if err := json.Unmarshal(raw, &w.append); err != nil || w.append.TenantID != h.tenant {
		h.mu.Unlock()
		return nil, fmt.Errorf("unexpected F3 serving append %q: %v", w.append.TenantID, err)
	}
	switch w.append.Kind {
	case authority.KindIntent:
		if h.intent != nil {
			h.mu.Unlock()
			return nil, errors.New("unexpected second F3 intent")
		}
		h.intent = &w
	case authority.KindRevoke:
		h.held, h.terminal = true, &w
		h.arrived <- w
		h.mu.Unlock()
		select {
		case d := <-h.delivered:
			if err := req.Context().Err(); err != nil {
				if d.response != nil {
					if closeErr := d.response.Body.Close(); closeErr != nil {
						h.mu.Lock()
						h.closeErr = closeErr
						h.mu.Unlock()
					}
				}
				return nil, err
			}
			if d.err == nil && d.response.StatusCode == http.StatusOK {
				h.beforeACK()
			}
			return d.response, d.err
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	h.mu.Unlock()
	return h.base.RoundTrip(w.request(req.Context()))
}

func (w fxF3Wire) request(ctx context.Context) *http.Request {
	req := w.req.Clone(ctx)
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(w.raw)), nil }
	req.Body, _ = req.GetBody()
	return req
}

func (h *fxF3Hold) deliver(ctx context.Context, sw *pp10TransportSwitch, w fxF3Wire, verify func([]byte) error) (int, []byte, error) {
	fresh, cancel := context.WithCancel(ctx)
	defer cancel()
	resp, err := h.base.RoundTrip(w.request(fresh))
	status := 0
	var raw []byte
	if resp != nil {
		status = resp.StatusCode
		if resp.Body == nil {
			err = errors.Join(err, errors.New("F3 append transport returned no response body"))
		} else if err != nil {
			err = errors.Join(err, resp.Body.Close())
		} else {
			var readErr error
			raw, readErr = io.ReadAll(resp.Body)
			err = errors.Join(readErr, resp.Body.Close())
			if err == nil && status == http.StatusOK {
				err = verify(raw)
			}
			if err == nil {
				buffered := *resp
				buffered.Body = io.NopCloser(bytes.NewReader(raw))
				buffered.Request = w.req
				resp = &buffered
			}
		}
	} else if err == nil {
		err = errors.New("F3 append transport returned neither a response nor an error")
	}
	if err = errors.Join(err, fresh.Err()); err != nil {
		resp = nil
	}
	// No live transport body is handed through this channel. The waiting
	// request can have canceled without leaving a response body unclosed.
	sw.Use(h.base)
	h.delivered <- fxF3Delivery{resp, err}
	return status, raw, err
}

type fxF3Blocker struct {
	conn        *pgx.Conn
	tx          pgx.Tx
	wire        net.Conn
	acquired    chan error
	lockDone    chan struct{}
	stop        chan context.Context
	done        chan struct{}
	stopping    bool
	err         error // owner writes before closing done
	cleanupOnce sync.Once
	cleanupErr  error
}

// After start, only this worker uses or closes the detached connection.
// Even a canceled lock acquisition takes the same exit path.
func (b *fxF3Blocker) start(ctx context.Context, sql string, args ...any) {
	b.acquired = make(chan error, 1)
	b.lockDone = make(chan struct{})
	b.stop = make(chan context.Context, 1)
	b.done = make(chan struct{})
	go func() {
		defer close(b.done)
		var err error
		if sql != "" {
			_, err = b.tx.Exec(ctx, sql, args...)
		}
		b.acquired <- err
		close(b.lockDone)
		cleanup := <-b.stop
		b.err = errors.Join(b.tx.Rollback(cleanup), b.conn.Close(cleanup))
	}()
}

func (b *fxF3Blocker) wait(ctx context.Context) error {
	select {
	case err := <-b.acquired:
		return errors.Join(err, ctx.Err())
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *fxF3Blocker) release(ctx context.Context) error {
	if b.conn == nil {
		return nil
	}
	if b.tx == nil {
		return b.conn.Close(ctx)
	}
	if b.done == nil {
		b.start(ctx, "")
	}
	if !b.stopping {
		b.stop <- ctx
		b.stopping = true
	}
	select {
	case <-b.done:
		return b.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Only terminate a disposable backend if both its captured PID and
// configured identity match. Never use termination to qualify a race.
func fxF3Terminate(ctx context.Context, db *pgxpool.Pool, id fxF3Backend) error {
	var gone bool
	err := db.QueryRow(ctx, `SELECT coalesce((SELECT pg_terminate_backend(pid,1000) FROM pg_stat_activity
		WHERE pid=$1 AND application_name=$2 AND usename=$3 AND datname=current_database()),true)`,
		int32(id.PID), id.App, id.Role).Scan(&gone)
	if err == nil && !gone {
		err = fmt.Errorf("owned backend %d did not exit", id.PID)
	}
	return err
}

func (b *fxF3Blocker) cleanup(db *pgxpool.Pool, id fxF3Backend) error {
	b.cleanupOnce.Do(func() {
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		err := b.release(ctx)
		stop()
		if err == nil {
			return
		}
		// Only the worker closes pgx. Force the underlying socket to
		// wake without touching the active pgx state from another goroutine.
		_ = b.wire.SetDeadline(time.Now())
		_ = b.wire.Close()
		fallback, finish := context.WithTimeout(context.Background(), 3*time.Second)
		defer finish()
		b.cleanupErr = errors.Join(err, fxF3Terminate(fallback, db, id), b.release(fallback))
	})
	return b.cleanupErr
}

func fxF3BeginBlocker(t *testing.T, ctx context.Context, life *fxF3Lifecycle, pool, observer *pgxpool.Pool, expected fxF3Backend) *fxF3Blocker {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	fxF3Must(t, err)
	// Remove the connection from the disposable pool immediately. A
	// failed join can never leave it checked out during pool teardown.
	owned := conn.Hijack()
	b := &fxF3Blocker{conn: owned, wire: owned.PgConn().Conn()}
	actual := expected
	actual.PID = owned.PgConn().PID()
	life.own(t, "postgres_blocker", fmt.Sprintf("%s/%d", actual.App, actual.PID),
		func() error { return b.cleanup(observer, actual) })
	if actual != expected {
		t.Fatalf("blocker changed PID before dispatch: got %+v, want %+v", actual, expected)
	}
	b.tx, err = b.conn.Begin(ctx)
	fxF3Must(t, err)
	return b
}

type fxF3Fault struct {
	db                       *pgxpool.Pool
	flag, fn, parkFn, marker string
}

// Install a tenant-scoped f02ParkPhaseOne interlock, with a distinct
// test-only abort flag that is readable by the actual serving login.
func fxF3InstallFault(t *testing.T, life *fxF3Lifecycle, f *membershipHTTP, serving fxF3Backend, key int32) fxF3Fault {
	t.Helper()
	db := f.e.st.DB
	schema := f.records.Config().ConnConfig.RuntimeParams["search_path"]
	q := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
	z := fxF3Fault{db, q("fx_f3_flag"), q("fx_f3_abort"), q("fx_f3_park"), "FX_F3_RESOLVER_" + f.e.tenant}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	tx, err := db.Begin(ctx)
	fxF3Must(t, err)
	defer tx.Rollback(ctx)
	ddl := []string{
		"CREATE TABLE " + z.flag + "(armed boolean NOT NULL, after_audit bigint NOT NULL)",
		"INSERT INTO " + z.flag + " VALUES(false,0)",
		"GRANT SELECT ON " + z.flag + " TO " + pgx.Identifier{serving.Role}.Sanitize(),
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $f$
			BEGIN
				PERFORM pg_advisory_xact_lock(743402,%d);
				RETURN NEW;
			END $f$`, z.parkFn, key),
		fmt.Sprintf(`CREATE TRIGGER fx_f3_park BEFORE UPDATE OF position ON synthetic_authority_position
			FOR EACH ROW WHEN (OLD.tenant_id='%s'::uuid) EXECUTE FUNCTION %s()`, f.e.tenant, z.parkFn),
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $f$
			DECLARE enabled boolean; floor_id bigint; gate_id bigint; gate_at timestamptz; gate_xmin text;
			BEGIN
				SELECT armed,after_audit INTO STRICT enabled,floor_id FROM %s;
				IF NOT enabled THEN RETURN NEW; END IF;
				SELECT id,created_at,xmin::text INTO gate_id,gate_at,gate_xmin FROM %s
					WHERE tenant_id=OLD.tenant_id AND id>floor_id AND action='refusal' AND outcome='unknown'
					ORDER BY id DESC LIMIT 1;
				RAISE LOG '%s' USING DETAIL = json_build_object(
					'pid',pg_backend_pid(),'application',current_setting('application_name'),'role',current_user,
					'tenant',OLD.tenant_id,'xid',pg_current_xact_id()::text,'at',clock_timestamp(),
					'gate_id',gate_id,'gate_at',gate_at,'gate_xmin',gate_xmin,
					'position',OLD.position,'old_ack',OLD.acked_position,'new_ack',NEW.acked_position,
					'old_acked_digest',OLD.acked_digest,'new_acked_digest',NEW.acked_digest)::text;
				RAISE EXCEPTION '%s' USING ERRCODE='P0001';
			END $f$`, z.fn, z.flag, q("synthetic_recovery_audit"), z.marker, z.marker),
		fmt.Sprintf(`CREATE TRIGGER fx_f3_abort BEFORE UPDATE ON synthetic_authority_position
			FOR EACH ROW WHEN (OLD.tenant_id='%s'::uuid) EXECUTE FUNCTION %s()`, f.e.tenant, z.fn),
	}
	table := q("synthetic_authority_position")
	for i, sql := range ddl {
		_, err := tx.Exec(ctx, sql)
		fxF3Must(t, err)
		switch i {
		case 0:
			life.ddl(t, db, "postgres_flag_table", z.flag, "DROP TABLE IF EXISTS "+z.flag,
				"SELECT to_regclass($1) IS NULL", z.flag)
		case 3, 5:
			name := z.parkFn
			if i == 5 {
				name = z.fn
			}
			life.ddl(t, db, "postgres_trigger_function", name, "DROP FUNCTION IF EXISTS "+name+"()",
				"SELECT to_regprocedure($1) IS NULL", name+"()")
		case 4, 6:
			name := "fx_f3_park"
			if i == 6 {
				name = "fx_f3_abort"
			}
			life.ddl(t, db, "postgres_trigger", table+"/"+name, "DROP TRIGGER IF EXISTS "+name+" ON "+table,
				"SELECT NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid=to_regclass($1) AND tgname=$2)", table, name)
		}
	}
	fxF3Must(t, tx.Commit(ctx))
	return z
}

func (z fxF3Fault) set(t *testing.T, ctx context.Context, armed bool, floor int64) time.Time {
	t.Helper()
	var at time.Time
	fxF3Must(t, z.db.QueryRow(ctx, "UPDATE "+z.flag+" SET armed=$1,after_audit=$2 RETURNING clock_timestamp()", armed, floor).Scan(&at))
	fxF3Receipt(t, "abort flag", struct {
		Armed bool
		Floor int64
		At    time.Time
	}{armed, floor, at})
	return at
}

type fxF3AuditRow struct {
	ID                            int64
	Tenant, Action, Outcome, Xmin string
	Actor                         *string
	Digest                        []byte
	At                            time.Time
}

func fxF3Audits(t *testing.T, ctx context.Context, f *membershipHTTP) []fxF3AuditRow {
	t.Helper()
	rows, err := f.e.st.DB.Query(ctx, `SELECT id,tenant_id::text,action,outcome,actor_id::text,detail_digest,created_at,xmin::text
		FROM synthetic_recovery_audit WHERE tenant_id=$1 ORDER BY id`, f.e.tenant)
	fxF3Must(t, err)
	defer rows.Close()
	var result []fxF3AuditRow
	for rows.Next() {
		var a fxF3AuditRow
		fxF3Must(t, rows.Scan(&a.ID, &a.Tenant, &a.Action, &a.Outcome, &a.Actor, &a.Digest, &a.At, &a.Xmin))
		result = append(result, a)
	}
	fxF3Must(t, rows.Err())
	return result
}

func fxF3Unknown(before, after []fxF3AuditRow, tenant string, head authority.HeadInfo) (fxF3AuditRow, bool) {
	if len(after) != len(before)+1 || !reflect.DeepEqual(before, append([]fxF3AuditRow(nil), after[:len(before)]...)) {
		return fxF3AuditRow{}, false
	}
	a := after[len(before)]
	detail, _ := json.Marshal([]any{string(records.GateClosedTransition), head.AuthorityHead, head.AuthorityHeadDigest.String()})
	want := sha256.Sum256(detail)
	return a, a.ID > 0 && (len(before) == 0 || a.ID > before[len(before)-1].ID) && a.Tenant == tenant &&
		a.Action == "refusal" && a.Outcome == "unknown" && a.Actor == nil && a.Xmin != "" && bytes.Equal(a.Digest, want[:])
}

func fxF3Allows(t *testing.T, ctx context.Context, f *membershipHTTP, s pp10Surface) []int64 {
	t.Helper()
	rows, err := f.e.st.DB.Query(ctx, fmt.Sprintf(
		"SELECT %s FROM %s WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY %s",
		s.Order, s.AuditTable, s.Order), f.e.tenant, f.e.users["alice"], s.Grant, s.Action)
	fxF3Must(t, err)
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		fxF3Must(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	fxF3Must(t, rows.Err())
	return ids
}

func fxF3Zero(before, after []int64) bool { return reflect.DeepEqual(before, after) }

func fxF3ExpectedBody(t *testing.T, f *membershipHTTP, s pp10Surface) string {
	t.Helper()
	switch s.ID {
	case "M":
		return "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n"
	case "I":
		return inspectionEventBytes
	}
	// This unpaginated fixture has exactly rows/count and no next_cursor.
	// Neither surface inherits keys or omission rules from product types.
	type lifecycleRow struct {
		HoldID string `json:"hold_id"`
		State  string `json:"state"`
	}
	type auditRow struct {
		Action  string    `json:"action"`
		Outcome string    `json:"outcome"`
		At      time.Time `json:"at"`
	}
	page := struct {
		Rows  []any `json:"rows"`
		Count int   `json:"count"`
	}{Rows: []any{}}
	var q string
	switch s.ID {
	case "L":
		q = "SELECT h.id::text,h.state FROM holds h WHERE h.tenant_id=$1 AND h.matter_id=$2 ORDER BY h.id LIMIT 21"
	case "A":
		q = "SELECT a.action,a.outcome,a.created_at FROM synthetic_read_audit_source a WHERE a.tenant_id=$1 AND a.matter_id=$2 ORDER BY a.audit_id LIMIT 21"
	default:
		t.Fatalf("unknown F3 surface %q", s.ID)
	}
	rows, err := f.e.st.DB.Query(f.ctx, q, f.e.tenant, f.matter)
	fxF3Must(t, err)
	defer rows.Close()
	for rows.Next() {
		if s.ID == "A" {
			var row auditRow
			fxF3Must(t, rows.Scan(&row.Action, &row.Outcome, &row.At))
			row.At = row.At.UTC()
			page.Rows = append(page.Rows, row)
		} else {
			var row lifecycleRow
			fxF3Must(t, rows.Scan(&row.HoldID, &row.State))
			page.Rows = append(page.Rows, row)
		}
	}
	fxF3Must(t, rows.Err())
	page.Count = len(page.Rows)
	if page.Count == 0 || page.Count > 20 {
		t.Fatalf("want independently seeded nonempty unpaginated %s projection, got %d", s.ID, page.Count)
	}
	body, err := json.Marshal(page)
	fxF3Must(t, err)
	return string(body) + "\n"
}

func fxF3BodyControl(t *testing.T, actual *httptest.ResponseRecorder, status int, expected string) {
	t.Helper()
	response := func(body string, disclose bool) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		for k, values := range fxF3PublicHeaders() {
			rec.Header()[k] = values
		}
		if disclose {
			rec.Header().Set("X-Gate-State", "CLOSED_TRANSITION")
		}
		rec.WriteHeader(status)
		_, _ = rec.WriteString(body)
		// Change only the mutable map after sending. A predicate using
		// Header() would now miss the leak and reject the clean response.
		if disclose {
			rec.Header().Del("X-Gate-State")
		} else {
			rec.Header().Set("X-Gate-State", "CLOSED_TRANSITION")
		}
		return rec
	}
	good := response(expected, false)
	raw := strings.TrimSpace(expected)
	field := `,"gate_state":"CLOSED_TRANSITION"}`
	if status == 200 {
		field = `,"extra_protected":"private fixture value"}`
	}
	var bad *httptest.ResponseRecorder
	if strings.HasSuffix(raw, "}") {
		bad = response(strings.TrimSuffix(raw, "}")+field+"\n", false)
	} else {
		// The inspection projection is a JSON event array, not an object:
		// preserve the top-level array and copy one event, adding the extra
		// protected field inside the copy only. The actual response must
		// still equal the exact seeded array bytes, byte for byte.
		var events []json.RawMessage
		if err := json.Unmarshal([]byte(raw), &events); err != nil || len(events) == 0 {
			t.Fatalf("expected a JSON object or nonempty event array for the copied response control, got %q", raw)
		}
		var seeded any
		if err := json.Unmarshal(events[len(events)-1], &seeded); err != nil {
			t.Fatalf("copying the last seeded inspection event: %v", err)
		}
		object, ok := seeded.(map[string]any)
		if !ok {
			t.Fatalf("expected an object inspection event to copy, got %T", seeded)
		}
		if status == 200 {
			object["extra_protected"] = "private fixture value"
		} else {
			object["gate_state"] = "CLOSED_TRANSITION"
		}
		copied := make([]any, 0, len(events)+1)
		for _, one := range events {
			copied = append(copied, one)
		}
		copied = append(copied, object)
		tampered, err := json.Marshal(copied)
		if err != nil {
			t.Fatalf("encode copied inspection event control: %v", err)
		}
		bad = response(string(tampered), false)
	}
	leaked := response(expected, true)
	fxF3Response(t, "body comparator accepted input", good)
	fxF3Response(t, "body comparator rejected input", bad)
	fxF3Response(t, "sent-header comparator rejected input", leaked)
	if !json.Valid(bad.Body.Bytes()) || !fxF3Body(good, status, expected) || fxF3Body(bad, status, expected) ||
		fxF3Body(leaked, status, expected) || !fxF3Body(actual, status, expected) {
		t.Fatal("exact body/header control or actual receipt failed")
	}
}

type fxF3Chain struct {
	Head    authority.HeadInfo
	Records []authority.Record
}

func fxF3ChainFor(t *testing.T, ctx context.Context, operator *authority.Client, tenant, label string) fxF3Chain {
	t.Helper()
	h, err := operator.Head(ctx, tenant)
	fxF3Must(t, err)
	rs, err := operator.Chain(ctx, tenant, 0)
	fxF3Must(t, err)
	c := fxF3Chain{h, rs}
	fxF3Receipt(t, label, c)
	fxF3Must(t, operator.VerifyChain(rs, h))
	prev, digest := h.GenesisDigest, h.GenesisDigest
	if uint64(len(rs)) != h.SlotHead {
		t.Fatal("chain truncated or above head")
	}
	for i, r := range rs {
		if r.TenantID != tenant || r.Slot != uint64(i+1) || r.PrevDigest != prev || (!r.Kind.IsAuthority() && r.Position != 0) {
			t.Fatalf("non-contiguous or foreign signed chain record at slot %d", r.Slot)
		}
		if r.Kind.IsAuthority() {
			digest = r.Digest
		}
		prev = r.Digest
	}
	if digest != h.AuthorityHeadDigest {
		t.Fatal("reported authority digest is not the last positioned record")
	}
	return c
}

type fxF3Target struct{ table, id, actor, grant string }

func fxF3TargetFor(t *testing.T, f *membershipHTTP, s pp10Surface) fxF3Target {
	t.Helper()
	v := fxF3Target{"synthetic_read_grants", s.Grant, f.e.users["erin"], s.Grant}
	switch s.ID {
	case "M":
		v.table = "synthetic_membership_grants"
	case "I":
		v.table = "synthetic_inspection_requests"
		fxF3Must(t, f.e.st.DB.QueryRow(f.ctx, "SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2", f.e.tenant, s.Grant).Scan(&v.id))
	}
	return v
}

type fxF3PG struct {
	Position, Ack   uint64
	AckDigest, Root []byte
	Pending         []string
	PendingXmin     []string
	Target          fxF3Image
}

type fxF3Image map[string]json.RawMessage

func (im fxF3Image) revoked() bool { return string(im["revoked_at"]) != "null" }

// Observe scalars directly, using exact decimal epoch values rather than
// floats or captureRowState. Define the whole signed projection by surface.
func fxF3TargetImage(t *testing.T, ctx context.Context, db *pgxpool.Pool, tenant string, target fxF3Target) fxF3Image {
	t.Helper()
	query := func(columns string) pgx.Row {
		return db.QueryRow(ctx, "SELECT "+columns+" FROM "+target.table+" WHERE tenant_id=$1 AND id=$2", tenant, target.id)
	}
	im := make(fxF3Image)
	put := func(key string, value any) {
		raw, err := json.Marshal(value)
		fxF3Must(t, err)
		im[key] = raw
	}
	num := func(value *string) json.RawMessage {
		if value == nil {
			return json.RawMessage("null")
		}
		return json.RawMessage(*value)
	}
	const times = "extract(epoch from expires_at)::text,extract(epoch from revoked_at)::text"
	var expires, revoked, approved *string
	switch target.table {
	case "synthetic_membership_grants":
		var approver string
		fxF3Must(t, query("approver_id::text,extract(epoch from approved_at)::text,"+times).Scan(&approver, &approved, &expires, &revoked))
		put("approver_id", approver)
		put("approved_at", num(approved))
	case "synthetic_inspection_requests":
		var grant string
		var approver *string
		var revision *int64
		fxF3Must(t, query("grant_id::text,approver_id::text,approval_revision,"+times).Scan(&grant, &approver, &revision, &expires, &revoked))
		if grant != target.grant {
			t.Fatal("inspection request no longer binds the measured grant")
		}
		put("grant_id", grant)
		put("approver_id", approver)
		put("approval_revision", revision)
	case "synthetic_read_grants":
		var owner string
		var epoch int64
		fxF3Must(t, query("owner_id::text,owner_epoch,extract(epoch from approved_at)::text,"+times).Scan(&owner, &epoch, &approved, &expires, &revoked))
		put("owner_id", owner)
		put("owner_epoch", epoch)
		put("approved_at", num(approved))
	default:
		t.Fatalf("unknown F3 signed target table %q", target.table)
	}
	put("expires_at", num(expires))
	put("revoked_at", num(revoked))
	return im
}

func fxF3PGFor(t *testing.T, ctx context.Context, f *membershipHTTP, target fxF3Target) fxF3PG {
	t.Helper()
	var p fxF3PG
	fxF3Must(t, f.e.st.DB.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root,
	ARRAY(SELECT to_jsonb(p)::text FROM synthetic_authority_pending p WHERE p.tenant_id=$1 ORDER BY p.position),
	ARRAY(SELECT p.xmin::text FROM synthetic_authority_pending p WHERE p.tenant_id=$1 ORDER BY p.position)
	FROM synthetic_authority_position WHERE tenant_id=$1`, f.e.tenant).Scan(&p.Position, &p.Ack, &p.AckDigest, &p.Root, &p.Pending, &p.PendingXmin))
	p.Target = fxF3TargetImage(t, ctx, f.e.st.DB, f.e.tenant, target)
	fxF3Receipt(t, "PostgreSQL position, ack and pending rows", p)
	return p
}

type fxF3Pending struct {
	Position  uint64
	Kind      string
	Table     string `json:"grant_table"`
	Grant     string `json:"grant_id"`
	Actor     string `json:"actor_id"`
	Tenant    string `json:"tenant_id"`
	Intent    string `json:"intent_id"`
	Governing string `json:"governing_digest"`
	DBBinding string `json:"db_binding"`
	Xmin      string `json:"-"`
}

func fxF3PendingFor(t *testing.T, p, baseline fxF3PG, target fxF3Target, tenant string) fxF3Pending {
	t.Helper()
	var pending fxF3Pending
	if p.Position != baseline.Position+1 || p.Ack != baseline.Ack || !bytes.Equal(p.AckDigest, baseline.AckDigest) ||
		!bytes.Equal(p.Root, baseline.Root) || baseline.Target.revoked() || !p.Target.revoked() || len(p.Pending) != 1 {
		t.Fatal("not the exact committed Phase 1 image with Phase 3 pending")
	}
	for key, expected := range baseline.Target {
		if key != "revoked_at" && !bytes.Equal(p.Target[key], expected) {
			t.Fatalf("revoke altered another signed target field %q", key)
		}
	}
	fxF3Must(t, json.Unmarshal([]byte(p.Pending[0]), &pending))
	if pending.Position != p.Position || pending.Tenant != tenant || pending.Kind != "revoke" || pending.Table != target.table ||
		pending.Grant != target.id || pending.Actor != target.actor || pending.Intent == "" || pending.DBBinding == "" {
		t.Fatalf("wrong Phase 1 identity: %+v", pending)
	}
	if len(p.PendingXmin) != 1 || p.PendingXmin[0] == "" {
		t.Fatalf("want exactly one Phase 1 pending row inserting transaction, got %v", p.PendingXmin)
	}
	pending.Xmin = p.PendingXmin[0]
	return pending
}

// The product's dbBindingOf query inside the Phase-1 transaction
// (internal/records/synthetic_transition.go).
const fxF3BindingSQL = "SELECT pg_current_wal_lsn()::text, txid_current()::text"

func fxF3HexLSN(s string) bool {
	digits := func(v string) bool {
		if v == "" || len(v) > 8 {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' && c < 'A' || c > 'F' {
				return false
			}
		}
		return true
	}
	hi, lo, ok := strings.Cut(s, "/")
	return ok && digits(hi) && digits(lo)
}

// fxF3BindPending binds the pending row's db_binding to original A's real
// Phase-1 transaction from passive observations only: the dbBindingOf SELECT
// must have executed on A's measured backend inside the traced Phase-1
// transaction before the position advance, and the binding's txid must equal
// the pending row's inserting transaction (xmin). A committed LSN cannot be
// re-observed later, so its exact text form is the remaining check; no AC
// wire value is trusted here.
func fxF3BindPending(t *testing.T, trace []fxF3SQL, backend fxF3Backend, request fxF3RequestBinding, pending fxF3Pending) {
	t.Helper()
	binding, txid, ok := strings.Cut(pending.DBBinding, "|")
	if !ok || !fxF3HexLSN(binding) {
		t.Fatalf("pending db_binding %q is not an LSN|txid Phase-1 binding", pending.DBBinding)
	}
	if txid == "" || txid != pending.Xmin {
		t.Fatalf("pending db_binding txid %q is not the pending row's inserting transaction %q", txid, pending.Xmin)
	}
	selected, advanced := -1, -1
	for i, q := range trace {
		if q.PID != backend.PID || q.Request != request {
			continue
		}
		switch {
		case q.Query == fxF3BindingSQL:
			if selected >= 0 || q.Failed {
				t.Fatalf("original A issued the Phase-1 db binding SELECT more than once or it failed: %+v", q)
			}
			if q.Tag != "SELECT 1" {
				t.Fatalf("unexpected db binding SELECT result tag %q", q.Tag)
			}
			selected = i
		case q.Query == fxF3Advance && q.Tag == "UPDATE 1" && advanced < 0:
			advanced = i
		}
	}
	if selected < 0 || advanced <= selected {
		t.Fatalf("db binding SELECT did not run inside A's measured Phase-1 transaction before the position advance: selected=%d advanced=%d", selected, advanced)
	}
}

// Compare complete JSON objects, rejecting unknown, missing and duplicate
// keys. Raw scalar comparison keeps the exact (not rounded) epoch values.
func fxF3ExactObject(raw json.RawMessage, expected fxF3Image) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(expected))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || expected[name] == nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || !bytes.Equal(value, expected[name]) {
			return false
		}
		seen[name] = true
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || len(seen) != len(expected) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func fxF3Transition(raw json.RawMessage, target fxF3Target, id string, row fxF3Image) bool {
	var shape struct {
		Applied json.RawMessage `json:"applied"`
	}
	if json.Unmarshal(raw, &shape) != nil || !fxF3ExactObject(shape.Applied, row) {
		return false
	}
	str := func(s string) json.RawMessage {
		encoded, _ := json.Marshal(s)
		return encoded
	}
	return fxF3ExactObject(raw, fxF3Image{
		"kind": str("revoke"), "grant_table": str(target.table), "grant_id": str(target.id),
		"actor_id": str(target.actor), "requested_by": str(target.actor), "intent_id": str(id), "applied": shape.Applied,
	})
}

// Match the *ordinary* slot expectations and the exact terminal. In the
// unpositioned window there is exactly one suffix record and no terminal.
func fxF3Structure(base, next fxF3Chain, tenant string, target fxF3Target, id string, before, after fxF3Image, intent authority.AppendRequest, terminal *authority.AppendRequest) bool {
	extra := 1
	if terminal != nil {
		extra = 2
	}
	if len(next.Records) != len(base.Records)+extra || len(base.Records) == 0 ||
		next.Head.SlotHead != base.Head.SlotHead+uint64(extra) ||
		!reflect.DeepEqual(base.Records, next.Records[:len(base.Records)]) ||
		next.Head.CompletionRoot != base.Head.CompletionRoot ||
		next.Head.ActiveLineage != base.Head.ActiveLineage || next.Head.ControlSlot.Kind != "" || next.Head.RecoveryActive {
		return false
	}
	i := next.Records[len(base.Records)]
	var ip struct {
		Transition json.RawMessage `json:"transition"`
	}
	intentID, _ := json.Marshal(id)
	if json.Unmarshal(i.Payload, &ip) != nil || !fxF3Transition(ip.Transition, target, id, before) ||
		!fxF3ExactObject(i.Payload, fxF3Image{"intent_id": intentID, "transition": ip.Transition}) ||
		i.Kind != authority.KindIntent || i.Position != 0 || i.TenantID != tenant || i.Slot != base.Head.SlotHead+1 ||
		i.PrevDigest != base.Records[len(base.Records)-1].Digest || !fxF3WireMatches(i, intent, base.Head.AuthorityHead) {
		return false
	}
	if terminal == nil {
		return next.Head.AuthorityHead == base.Head.AuthorityHead && next.Head.AuthorityHeadDigest == base.Head.AuthorityHeadDigest &&
			len(next.Head.UnresolvedIntents) == 1 && next.Head.UnresolvedIntents[0] == id
	}
	a := next.Records[len(base.Records)+1]
	return fxF3Transition(a.Payload, target, id, after) &&
		a.Kind == authority.KindRevoke && a.TenantID == tenant && a.Slot == i.Slot+1 && a.PrevDigest == i.Digest &&
		a.Position == base.Head.AuthorityHead+1 && a.Position == next.Head.AuthorityHead &&
		a.Digest == next.Head.AuthorityHeadDigest && a.CompletionRoot == next.Head.CompletionRoot && len(next.Head.UnresolvedIntents) == 0 &&
		fxF3WireMatches(a, *terminal, base.Head.AuthorityHead)
}

func fxF3WireMatches(r authority.Record, w authority.AppendRequest, n uint64) bool {
	return w.Peer.Lineage != nil && w.Peer.Operator == nil && w.Admission == nil &&
		r.Kind == w.Kind && r.TenantID == w.TenantID && r.Slot == w.ExpectedSlot && w.ExpectedAuthorityHead == n &&
		r.Position == w.Position && r.GoverningDigest == w.GoverningDigest && r.DBBinding == w.DBBinding &&
		bytes.Equal(r.Payload, w.Payload)
}

// Verify the serving proof on each captured request as well as the AC
// signatures on the persisted chain. The frame contains the ordinary CAS
// view and exact payload and has no control-owner admission.
func fxF3SignedAppend(w authority.AppendRequest, deployment, tenant string, lineage authority.Digest) bool {
	p := w.Peer.Lineage
	if p == nil || p.Nonce == 0 || p.Lineage() != lineage || w.TenantID != tenant || w.Peer.Operator != nil || w.Admission != nil {
		return false
	}
	pub, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	mutation, err := json.Marshal(struct {
		Op      string           `json:"op"`
		Kind    authority.Kind   `json:"kind"`
		Tenant  string           `json:"tenant"`
		Payload json.RawMessage  `json:"payload"`
		Pos     uint64           `json:"position"`
		Gov     authority.Digest `json:"gov"`
		Slot    uint64           `json:"slot"`
		Head    uint64           `json:"head"`
		DB      string           `json:"db,omitempty"`
	}{"append", w.Kind, tenant, w.Payload, w.Position, w.GoverningDigest, w.ExpectedSlot, w.ExpectedAuthorityHead, w.DBBinding})
	if err != nil {
		return false
	}
	frame, err := json.Marshal(struct {
		Domain     string           `json:"domain"`
		Deployment string           `json:"deployment"`
		Tenant     string           `json:"tenant"`
		Op         string           `json:"op"`
		Request    authority.Digest `json:"request"`
		Lineage    authority.Digest `json:"lineage"`
		Nonce      uint64           `json:"nonce"`
	}{"pp10-ac-proof-v1", deployment, tenant, "append", sha256.Sum256(mutation), lineage, p.Nonce})
	return err == nil && ed25519.Verify(pub, frame, p.Sig)
}

type fxF3Readiness struct {
	Gate     records.GateState
	Position uint64
	Digest   authority.Digest
}

func fxF3Ready(g records.GateState, h authority.HeadInfo) fxF3Readiness {
	return fxF3Readiness{g, h.AuthorityHead, h.AuthorityHeadDigest}
}

func fxF3MatchReady(got, want fxF3Readiness) bool {
	return got == want
}

func fxF3Gate(t *testing.T, ctx context.Context, f *membershipHTTP, serving *authority.Client) records.GateState {
	t.Helper()
	g := records.NewAuthorityGate(serving).GateStateFor(ctx, f.e.st.DB, f.e.tenant)
	fxF3Receipt(t, "direct readiness", g)
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	return g
}

func fxF3Controls(t *testing.T, r *drillRig, life *fxF3Lifecycle, logDB *pgxpool.Pool, operator *authority.Client, id string) {
	f, serving, _, _ := fxF3Fixture(t, r, life, logDB, operator)
	s := pp10SurfaceByID(t, pp10AllSurfaces(t, &pp10ContinuityFixture{http: f}), id)
	expected := fxF3ExpectedBody(t, f, s)
	open := fxF3ChainFor(t, f.ctx, operator, f.e.tenant, "independent signed positive control")
	openGate := fxF3Gate(t, f.ctx, f, serving)
	if openGate != records.GateOpenCurrent {
		t.Fatal("independent open control not ready")
	}
	target := fxF3TargetFor(t, f, s)
	base := fxF3PGFor(t, f.ctx, f, target)
	if !fxF3Baseline(base, open.Head) {
		t.Fatal("independent open tuple is not current")
	}
	before := fxF3Allows(t, f.ctx, f, s)
	rec := f.send(f.ctx, "alice", "GET", s.Path, "")
	fxF3Response(t, "independent real allow", rec)
	fxF3BodyControl(t, rec, 200, expected)
	after := fxF3Allows(t, f.ctx, f, s)
	fxF3Receipt(t, "zero predicate rejects independent allow IDs", [][]int64{before, after})
	if len(after) != len(before)+1 || fxF3Zero(before, after) ||
		!fxF3Zero(before, append([]int64(nil), after[:len(before)]...)) {
		t.Fatal("real positive allow did not add one ID or zero comparator was insensitive")
	}

	old := records.TransitionFault
	restore := sync.OnceFunc(func() { records.TransitionFault = old })
	func() {
		defer restore()
		records.TransitionFault = func(phase int) bool { return phase == 2 }
		life.own(t, "transition_fault_scope", f.e.tenant, func() error { restore(); return nil })
		rec = f.send(f.ctx, "erin", "POST", pp10SurfaceRevokePath(s), "")
	}()
	fxF3Response(t, "independent Phase 2 interruption", rec)
	if !fxF3Body(rec, 503, fxF3Unavailable) {
		t.Fatal("closed-control revoke did not interrupt")
	}
	closed := fxF3ChainFor(t, f.ctx, operator, f.e.tenant, "independent signed closed control")
	closedGate := fxF3Gate(t, f.ctx, f, serving)
	want := fxF3Readiness{records.GateClosedTransition, open.Head.AuthorityHead + 1, closed.Head.AuthorityHeadDigest}
	fxF3Receipt(t, "closed predicate rejects independently observed open control", fxF3Ready(openGate, open.Head))
	if !fxF3MatchReady(fxF3Ready(closedGate, closed.Head), want) ||
		fxF3MatchReady(fxF3Ready(openGate, open.Head), want) ||
		fxF3MatchReady(fxF3Ready(openGate, closed.Head), want) ||
		fxF3MatchReady(fxF3Ready(closedGate, open.Head), want) {
		t.Fatal("real opposite gate/head sensitivity control failed")
	}
	fxF3PendingFor(t, fxF3PGFor(t, f.ctx, f, target), base, target, f.e.tenant)
	unknownBefore := fxF3Audits(t, f.ctx, f)
	rec = f.send(f.ctx, "alice", "GET", s.Path, "")
	fxF3Response(t, "independent real unknown", rec)
	fxF3BodyControl(t, rec, 503, fxF3Unavailable)
	unknownAfter := fxF3Audits(t, f.ctx, f)
	fxF3Receipt(t, "independent committed audit ID sets", [][]fxF3AuditRow{unknownBefore, unknownAfter})
	if _, ok := fxF3Unknown(unknownBefore, unknownAfter, f.e.tenant, closed.Head); !ok {
		t.Fatal("real closed control did not commit one attributed unknown")
	}
	if _, ok := fxF3Unknown(unknownBefore, unknownBefore, f.e.tenant, closed.Head); ok {
		t.Fatal("unknown comparator accepted a missing row")
	}
	copied := append([]fxF3AuditRow(nil), unknownAfter...)
	last := len(copied) - 1
	copied[last].Tenant = "wrong tenant"
	fxF3Receipt(t, "unknown predicate rejects wrong tenant", copied[last])
	if _, ok := fxF3Unknown(unknownBefore, copied, f.e.tenant, closed.Head); ok {
		t.Fatal("unknown comparator accepted a wrong tenant")
	}
	copied[last] = unknownAfter[last]
	copied[last].Digest = make([]byte, sha256.Size)
	fxF3Receipt(t, "unknown predicate rejects wrong digest", copied[last])
	if _, ok := fxF3Unknown(unknownBefore, copied, f.e.tenant, closed.Head); ok {
		t.Fatal("unknown comparator accepted a wrong digest")
	}
	t.Log("FX_F3 unknown predicate rejected missing row")
}

func fxF3Baseline(pg fxF3PG, h authority.HeadInfo) bool {
	return pg.Position == h.AuthorityHead && pg.Ack == pg.Position && bytes.Equal(pg.AckDigest, h.AuthorityHeadDigest[:]) &&
		bytes.Equal(pg.Root, h.CompletionRoot[:]) && len(pg.Pending) == 0 && !pg.Target.revoked() && len(h.UnresolvedIntents) == 0
}

type fxF3Restart struct {
	request, ack string
}

func (m fxF3Restart) signal() error {
	if _, err := os.Stat(m.request); !os.IsNotExist(err) {
		return fmt.Errorf("cannot submit restart over pending request: %v", err)
	}
	if err := os.Remove(m.ack); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.WriteFile(m.request, []byte("1"), 0o600)
}

func (m fxF3Restart) wait(ctx context.Context, check func() (bool, error)) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var last error
	for {
		if _, err := os.Stat(m.request); os.IsNotExist(err) {
			if ready, err := check(); err != nil {
				last = err
			} else if ready {
				return ctx.Err()
			}
		} else if err != nil {
			return err
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return errors.Join(ctx.Err(), last)
		}
	}
}

// Configure only the controller-owned pgA, before any F3 fixture or backend
// exists. The existing q08-snapshot handshake stops and starts that instance.
func fxF3StartServerLog(t *testing.T, r *drillRig, life *fxF3Lifecycle) *pgxpool.Pool {
	t.Helper()
	var preflight map[string]struct {
		Database string `json:"database"`
		SystemID string `json:"system_identifier"`
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(r.results), "database-preflight.json"))
	fxF3Must(t, err)
	fxF3Must(t, json.Unmarshal(raw, &preflight))
	a, b := preflight["pgA"], preflight["pgB"]
	if a.Database != "charter" || b.Database != "charter" || a.SystemID == "" || b.SystemID == "" || a.SystemID == b.SystemID {
		t.Fatal("F3 server logging requires the controller's distinct pgA/pgB preflight identities")
	}
	dsn := os.Getenv("CHARTER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("F3 server logging requires the controller's pgA owner connection")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid F3 pgA owner connection configuration")
	}
	if !strings.EqualFold(cfg.ConnConfig.Host, "pgA") || cfg.ConnConfig.Database != a.Database || cfg.ConnConfig.User != "charter" {
		t.Fatal("refusing to configure server logging outside controller pgA")
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_f3_log_" + life.Attempt
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db := fxF3OpenPool(t, ctx, life, cfg, nil)
	identify := func(ctx context.Context) (time.Time, error) {
		var dbName, systemID string
		var started time.Time
		var owner bool
		var major int
		err := db.QueryRow(ctx, `SELECT current_database(), system_identifier::text, pg_postmaster_start_time(),
			(SELECT rolsuper FROM pg_roles WHERE rolname=current_user), current_setting('server_version_num')::int / 10000
			FROM pg_control_system()`).Scan(&dbName, &systemID, &started, &owner, &major)
		if err == nil && (dbName != a.Database || systemID != a.SystemID || !owner || major != 16) {
			err = errors.New("not the controller-owned PostgreSQL 16 pgA superuser connection")
		}
		return started, err
	}
	before, err := identify(ctx)
	fxF3Must(t, err)
	settings := []struct{ name, value string }{
		{"logging_collector", "on"}, {"log_destination", "stderr,jsonlog"}, {"log_timezone", "UTC"},
		{"log_rotation_age", "0"}, {"log_rotation_size", "0"},
		{"log_min_messages", "warning"}, {"log_min_error_statement", "error"}, {"log_error_verbosity", "default"},
	}
	var names, changed []string
	wanted := make(map[string]string)
	for _, setting := range settings {
		names = append(names, setting.name)
		wanted[setting.name] = setting.value
	}
	readSettings := func(ctx context.Context) (map[string]string, error) {
		var values map[string]string
		err := db.QueryRow(ctx, "SELECT jsonb_object_agg(name,setting) FROM pg_settings WHERE name=ANY($1::text[])", names).Scan(&values)
		return values, err
	}
	baseline, err := readSettings(ctx)
	fxF3Must(t, err)
	readOverrides := func(ctx context.Context) (int, error) {
		var count int
		err := db.QueryRow(ctx, `SELECT count(*) FROM pg_file_settings WHERE name=ANY($1::text[])
			AND sourcefile=current_setting('data_directory') || '/postgresql.auto.conf'`, names).Scan(&count)
		return count, err
	}
	overrides, err := readOverrides(ctx)
	fxF3Must(t, err)
	if overrides != 0 {
		t.Fatal("refusing to replace existing PostgreSQL ALTER SYSTEM log settings")
	}
	marker := fxF3Restart{drillMark(r, "q08-snapshot", "request"), drillMark(r, "q08-snapshot", "done")}
	setupComplete := false
	var restartPending atomic.Bool
	restoreLogger := sync.OnceValue(func() error {
		if len(changed) == 0 {
			return nil
		}
		// The driver removes the request marker BEFORE touching done. A
		// request that disappeared alone does not prove its generation
		// completed: submitting the next restart inside that window lets
		// the stale done marker make the driver skip it. When a restart
		// was submitted, wait for that generation's done ACK first; when
		// none was ever submitted there is no pending generation.
		var idleErr error
		if restartPending.Load() {
			idle, stopIdle := context.WithTimeout(context.Background(), 45*time.Second)
			idleErr = marker.wait(idle, func() (bool, error) {
				_, err := os.Stat(marker.ack)
				if err != nil && !os.IsNotExist(err) {
					return false, err
				}
				return err == nil, nil
			})
			stopIdle()
		}
		db.Reset()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		started, err := identify(ctx)
		if err != nil {
			return fmt.Errorf("logger cleanup identity: %w", err)
		}
		if !setupComplete {
			fxF3LogTail(t, ctx, db, filepath.Join(filepath.Dir(r.results), "fx-f3-logger-setup-failure.log"))
		}
		var resetErr error
		for _, name := range changed {
			if _, err := db.Exec(ctx, "ALTER SYSTEM RESET "+name); err != nil {
				resetErr = errors.Join(resetErr, fmt.Errorf("restore logger setting %s: %w", name, err))
			}
		}
		if idleErr != nil {
			return errors.Join(resetErr, fmt.Errorf("could not settle pending restart: %w", idleErr))
		}
		if err := marker.signal(); err != nil {
			return errors.Join(resetErr, fmt.Errorf("request logger restoration restart: %w", err))
		}
		ready, stop := context.WithTimeout(context.Background(), 45*time.Second)
		defer stop()
		err = marker.wait(ready, func() (bool, error) {
			db.Reset()
			after, err := identify(ready)
			if err != nil || !after.After(started) {
				return false, err
			}
			restored, err := readSettings(ready)
			if err != nil || !reflect.DeepEqual(restored, baseline) {
				return false, errors.Join(err, fmt.Errorf("got %v, want %v", restored, baseline))
			}
			remaining, err := readOverrides(ready)
			if err == nil && remaining != 0 {
				err = fmt.Errorf("%d owned ALTER SYSTEM overrides remain", remaining)
			}
			return err == nil, err
		})
		return errors.Join(resetErr, err)
	})
	for _, setting := range settings {
		// RESET is safe even if ALTER SYSTEM never committed. A failed
		// client response is not evidence that an override wasn't written.
		changed = append(changed, setting.name)
		life.own(t, "postgres_logger_override", a.SystemID+"/"+setting.name, restoreLogger)
		_, err := db.Exec(ctx, "ALTER SYSTEM SET "+setting.name+" = '"+setting.value+"'")
		fxF3Must(t, err)
	}
	fxF3Must(t, marker.signal())
	restartPending.Store(true)
	ack, stopAck := context.WithTimeout(context.Background(), 45*time.Second)
	defer stopAck()
	fxF3Must(t, marker.wait(ack, func() (bool, error) {
		_, err := os.Stat(marker.ack)
		return err == nil, err
	}))
	db.Reset()
	ready, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	after, err := identify(ready)
	fxF3Must(t, err)
	effective, err := readSettings(ready)
	fxF3Must(t, err)
	if !reflect.DeepEqual(effective, wanted) {
		t.Fatalf("PostgreSQL collector settings not effective: got %v, want %v", effective, wanted)
	}
	path, _, err := fxF3LogEnd(ready, db)
	fxF3Must(t, err)
	if !after.After(before) {
		t.Fatal("q08-snapshot did not restart the owned pgA postmaster")
	}
	setupComplete = true
	fxF3Receipt(t, "PostgreSQL collector source", map[string]any{"SystemID": a.SystemID, "BeforeRestart": before, "AfterRestart": after, "ServerFile": path})
	return db
}

const fxF3LogLimit = 4 << 20

func fxF3LogEnd(ctx context.Context, db *pgxpool.Pool) (path string, end int64, err error) {
	err = db.QueryRow(ctx, `SELECT path, (pg_stat_file(path, true)).size
		FROM pg_current_logfile('jsonlog') AS collector(path) WHERE path IS NOT NULL`).Scan(&path, &end)
	if err != nil {
		return "", 0, fmt.Errorf("locate PostgreSQL jsonlog collector file: %w", err)
	}
	return path, end, nil
}

type fxF3ServerEvent struct {
	Timestamp   string `json:"timestamp"`
	PID         uint32 `json:"pid"`
	User        string `json:"user"`
	Database    string `json:"dbname"`
	Application string `json:"application_name"`
	Session     string `json:"session_id"`
	Line        int64  `json:"line_num"`
	XID         uint32 `json:"txid"`
	Severity    string `json:"error_severity"`
	SQLState    string `json:"state_code"`
	Message     string `json:"message"`
	Detail      string `json:"detail"`
	Statement   string `json:"statement"`
}

type fxF3LogWindow struct {
	db             *pgxpool.Pool
	server, output string
	start          int64
}

func fxF3LogRead(ctx context.Context, db *pgxpool.Pool, path string, start, end int64) ([]byte, error) {
	if end < start || end-start > fxF3LogLimit {
		return nil, fmt.Errorf("PostgreSQL jsonlog window truncated or exceeds %d bytes", fxF3LogLimit)
	}
	if end == start {
		return nil, nil
	}
	var raw []byte
	if err := db.QueryRow(ctx, "SELECT pg_read_binary_file($1,$2,$3)", path, start, end-start).Scan(&raw); err != nil {
		return nil, err
	}
	if int64(len(raw)) != end-start {
		return raw, errors.New("short read of PostgreSQL jsonlog window")
	}
	return raw, nil
}

func fxF3LogSave(t *testing.T, output, server string, start int64, raw []byte) error {
	t.Helper()
	if err := os.WriteFile(output, raw, 0o600); err != nil {
		return err
	}
	fxF3Receipt(t, "PostgreSQL jsonlog artifact", map[string]any{
		"ServerFile": server, "ScanStart": start, "ScanEnd": start + int64(len(raw)),
		"Artifact": filepath.Base(output), "Bytes": len(raw), "SHA256": fmt.Sprintf("%x", sha256.Sum256(raw)),
	})
	return nil
}

func fxF3LogTail(t *testing.T, ctx context.Context, db *pgxpool.Pool, output string) {
	t.Helper()
	path, end, err := fxF3LogEnd(ctx, db)
	if err != nil {
		t.Logf("F3 diagnostic current PostgreSQL log unavailable: %v", err)
		return
	}
	start := max(0, end-fxF3LogLimit)
	raw, readErr := fxF3LogRead(ctx, db, path, start, end)
	if err := errors.Join(readErr, fxF3LogSave(t, output, path, start, raw)); err != nil {
		t.Logf("F3 diagnostic PostgreSQL log tail: %v", err)
	}
}

func (w fxF3LogWindow) diagnostics(t *testing.T, ctx context.Context) {
	t.Helper()
	var end int64
	if err := w.db.QueryRow(ctx, "SELECT (pg_stat_file($1)).size", w.server).Scan(&end); err != nil || end < w.start {
		t.Logf("F3 original PostgreSQL log window unavailable: offset=%d end=%d error=%v", w.start, end, err)
		fxF3LogTail(t, ctx, w.db, w.output+".diagnostic")
		return
	}
	start := max(w.start, end-fxF3LogLimit)
	if start != w.start {
		t.Logf("F3 diagnostic PostgreSQL log truncated to the last %d bytes", fxF3LogLimit)
	}
	raw, readErr := fxF3LogRead(ctx, w.db, w.server, start, end)
	if err := errors.Join(readErr, fxF3LogSave(t, w.output+".diagnostic", w.server, start, raw)); err != nil {
		t.Logf("F3 diagnostic PostgreSQL log window: %v", err)
	}
	if current, _, err := fxF3LogEnd(ctx, w.db); err == nil && current != w.server {
		fxF3LogTail(t, ctx, w.db, w.output+".current")
	}
}

// Read actual collector bytes within the same deadline as A and B. Save
// matched bytes even on a failed proof. Cleanup-only reads never qualify.
func (w fxF3LogWindow) retain(t *testing.T, ctx context.Context, marker string) ([]fxF3ServerEvent, error) {
	t.Helper()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	var events []fxF3ServerEvent
	var matching []byte
	err := func() error {
		for {
			path, end, err := fxF3LogEnd(ctx, w.db)
			if err != nil {
				return err
			}
			if path != w.server {
				return errors.New("PostgreSQL jsonlog rotated during the observation")
			}
			raw, err := fxF3LogRead(ctx, w.db, path, w.start, end)
			if err != nil {
				return err
			}
			// Finish the whole sample so a duplicate LOG/ERROR fails.
			events, matching = events[:0], matching[:0]
			for len(raw) > 0 {
				n := bytes.IndexByte(raw, '\n')
				if n < 0 {
					break // collector may still be writing the final line
				}
				line := raw[:n+1]
				raw = raw[n+1:]
				if !bytes.Contains(line, []byte(marker)) {
					continue
				}
				var e fxF3ServerEvent
				if err := json.Unmarshal(line, &e); err != nil {
					return fmt.Errorf("decode PostgreSQL jsonlog marker record: %w", err)
				}
				if e.Message == marker {
					events = append(events, e)
					matching = append(matching, line...)
				}
			}
			if len(events) >= 2 {
				return ctx.Err()
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				return fmt.Errorf("collector has %d marker records, want LOG and ERROR: %w", len(events), ctx.Err())
			}
		}
	}()
	if len(matching) != 0 {
		// Marker-only bytes need not form a contiguous file slice.
		writeErr := os.WriteFile(w.output, matching, 0o600)
		fxF3Receipt(t, "PostgreSQL log marker artifact", map[string]any{
			"Marker": marker, "ServerFile": w.server, "WindowStart": w.start,
			"Artifact": filepath.Base(w.output), "Bytes": len(matching), "SHA256": fmt.Sprintf("%x", sha256.Sum256(matching)),
		})
		err = errors.Join(err, writeErr, ctx.Err())
	}
	return events, err
}

type fxF3LogDetail struct {
	PID                            uint32
	Application, Role, Tenant, Xid string
	At                             time.Time
	GateID                         int64     `json:"gate_id"`
	GateAt                         time.Time `json:"gate_at"`
	GateXmin                       string    `json:"gate_xmin"`
	Position                       uint64
	OldAck                         uint64 `json:"old_ack"`
	NewAck                         uint64 `json:"new_ack"`
	OldAckDigest                   string `json:"old_acked_digest"`
	NewAckDigest                   string `json:"new_acked_digest"`
}

// PostgreSQL renders bytea values inside server-log JSON as \x-prefixed hex.
func fxF3LogDigest(value string) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "\\x"))
	if err != nil {
		return nil, fmt.Errorf("decode server-log digest %q: %w", value, err)
	}
	return decoded, nil
}

func fxF3ProveAbort(t *testing.T, ctx context.Context, db *pgxpool.Pool, backend fxF3Backend, z fxF3Fault, events []fxF3ServerEvent, trace []fxF3SQL, request fxF3RequestBinding, audit fxF3AuditRow, armed, dispatched, returned time.Time, pg fxF3PG, terminal authority.Digest) {
	t.Helper()
	fxF3Receipt(t, "retained PostgreSQL LOG and ERROR records", events)
	if len(events) != 2 || events[0].Severity != "LOG" || events[1].Severity != "ERROR" || events[1].SQLState != "P0001" {
		t.Fatalf("want exactly one PostgreSQL LOG followed by the injected ERROR, got %+v", events)
	}
	e, failure := events[0], events[1]
	const logTime = "2006-01-02 15:04:05.000 UTC"
	logged, err := time.Parse(logTime, e.Timestamp)
	fxF3Must(t, err)
	failed, err := time.Parse(logTime, failure.Timestamp)
	fxF3Must(t, err)
	var hit fxF3LogDetail
	fxF3Must(t, json.Unmarshal([]byte(e.Detail), &hit))
	xid, err := strconv.ParseUint(hit.Xid, 10, 64)
	fxF3Must(t, err)
	for _, event := range events {
		if event.Message != z.marker || event.PID != backend.PID || event.User != backend.Role || event.Application != backend.App ||
			event.Database != db.Config().ConnConfig.Database || event.XID == 0 || event.XID != uint32(xid) {
			t.Fatalf("unexpected PostgreSQL server-log identity: %+v", event)
		}
	}
	if e.Session == "" || failure.Session != e.Session || e.Line < 1 || failure.Line <= e.Line ||
		logged.Before(hit.At.Truncate(time.Millisecond)) || failed.Before(logged) || failed.After(returned.Truncate(time.Millisecond)) {
		t.Fatalf("PostgreSQL LOG and ERROR do not match the resolver session and time window: %+v / %+v", e, failure)
	}
	if hit.PID != backend.PID || hit.Application != backend.App ||
		hit.Role != backend.Role || hit.Tenant != audit.Tenant || hit.GateID != audit.ID || hit.GateXmin != audit.Xmin ||
		hit.GateXmin == strconv.FormatUint(uint64(e.XID), 10) || !hit.GateAt.Equal(audit.At) ||
		!audit.At.After(armed) || !audit.At.After(dispatched) ||
		!hit.At.After(audit.At) || hit.Position != pg.Position || hit.OldAck != pg.Ack || hit.NewAck != pg.Position {
		t.Fatalf("LOG is not the expected post-gate resolver update: %+v", hit)
	}
	// The resolver's aborted ack must be the real transition's ack: the OLD
	// row digest is the independently observed Phase-1 baseline and the NEW
	// row digest is the actual signed Phase-2 terminal.
	oldAckDigest, err := fxF3LogDigest(hit.OldAckDigest)
	fxF3Must(t, err)
	newAckDigest, err := fxF3LogDigest(hit.NewAckDigest)
	fxF3Must(t, err)
	if !bytes.Equal(oldAckDigest, pg.AckDigest) {
		t.Fatalf("abort LOG OLD.acked_digest %s is not the observed baseline ack digest", hit.OldAckDigest)
	}
	if !bytes.Equal(newAckDigest, terminal[:]) {
		t.Fatalf("abort LOG NEW.acked_digest %s is not the actual signed Phase 2 terminal digest", hit.NewAckDigest)
	}
	tenantLock, recheck, commit, abort, rollback := -1, -1, -1, -1, -1
	for i, q := range trace {
		if q.PID != backend.PID || q.Request != request {
			t.Fatalf("B changed request or backend at %+v", q)
		}
		if q.Query == fxF3TenantLock || q.Query == fxF3Recheck {
			if q.Tenant != audit.Tenant || q.Failed {
				t.Fatalf("B lost the measured tenant binding at %+v", q)
			}
			if q.Query == fxF3TenantLock && tenantLock == -1 {
				tenantLock = i
			}
			if q.Query == fxF3Recheck && recheck == -1 {
				recheck = i
			}
		}
		if strings.HasPrefix(q.Query, "INSERT INTO synthetic_recovery_audit") && q.Tag == "INSERT 0 1" {
			if i+1 < len(trace) && trace[i+1].Tag == "COMMIT" && trace[i+1].Query == "commit" {
				if commit >= 0 {
					t.Fatal("multiple committed B gate audit inserts")
				}
				commit = i + 1
			}
		}
		if strings.HasPrefix(q.Query, fxF3Ack) && q.SQLState == "P0001" {
			if abort >= 0 || q.Message != z.marker || q.Query != failure.Statement {
				t.Fatal("B resolver UPDATE exception does not uniquely match the server ERROR")
			}
			abort = i
		}
		if abort >= 0 && q.Tag == "ROLLBACK" && q.Query == "rollback" {
			rollback = i
		}
	}
	if tenantLock < 0 || recheck <= tenantLock || commit <= recheck || abort <= commit || rollback != abort+1 {
		t.Fatalf("missing ordered tenant lock -> recheck -> gate COMMIT -> resolver exception -> ROLLBACK: %d/%d/%d/%d/%d",
			tenantLock, recheck, commit, abort, rollback)
	}
	var status string
	fxF3Must(t, db.QueryRow(ctx, "SELECT pg_xact_status($1::text::xid8)", hit.Xid).Scan(&status))
	fxF3Must(t, ctx.Err())
	if status != "aborted" {
		t.Fatalf("resolver transaction %s is %s, want aborted", hit.Xid, status)
	}
	fxF3Receipt(t, "PostgreSQL resolver transaction status", []string{hit.Xid, status})
}

func fxF3OwnRequest(t *testing.T, life *fxF3Lifecycle, db *pgxpool.Pool, req *fxF3Request, id fxF3Backend,
	tr *fxF3Trace, binding fxF3RequestBinding, shutdown func(), restored func() bool, unhook func()) {
	t.Helper()
	life.own(t, "http_worker", fmt.Sprintf("%s/%d %s %s", id.App, id.PID, binding.Method, binding.Path), func() error {
		shutdown()
		var err error
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		select {
		case <-req.done:
		case <-ctx.Done():
			err = fmt.Errorf("worker did not join after cancel and barrier release: %w", ctx.Err())
			tr.interrupt()
			fallback, finish := context.WithTimeout(context.Background(), 3*time.Second)
			err = errors.Join(err, fxF3Terminate(fallback, db, id))
			select {
			case <-req.done:
			case <-fallback.Done():
				err = errors.Join(err, fmt.Errorf("worker still did not join: %w", fallback.Err()))
			}
			finish()
		}
		stop()
		select {
		case <-req.done:
			if restored != nil && !restored() {
				err = errors.Join(err, errors.New("joined worker left its transition hook installed"))
			}
		default:
			// The worker never joined: uninstall its captured fault hook so
			// a late wake-up cannot leak the interruption into another
			// surface, then report whether the scope came back clean.
			if unhook != nil {
				unhook()
				if restored != nil && !restored() {
					err = errors.Join(err, errors.New("unjoined worker left its transition hook installed after cancel"))
				}
			}
		}
		fxF3Response(t, binding.Method+" retained cleanup response", req.poll())
		if err != nil || t.Failed() {
			fxF3Receipt(t, binding.Method+" retained cleanup SQL trace", tr.snapshot())
		}
		return err
	})
}

func fxF3Race(t *testing.T, r *drillRig, life *fxF3Lifecycle, operator *authority.Client, id string, logDB *pgxpool.Pool) {
	logPrep, stopLogPrep := context.WithTimeout(context.Background(), 5*time.Second)
	serverLog, logOffset, logErr := fxF3LogEnd(logPrep, logDB)
	stopLogPrep()
	logWindow := fxF3LogWindow{logDB, serverLog, filepath.Join(filepath.Dir(r.results), "fx-f3-"+id+"-postgresql.log"), logOffset}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if logErr != nil {
			fxF3LogTail(t, ctx, logDB, logWindow.output+".diagnostic")
		} else {
			logWindow.diagnostics(t, ctx)
		}
	})
	fxF3Must(t, logErr)
	f, serving, sw, lineage := fxF3Fixture(t, r, life, logDB, operator)
	s := pp10SurfaceByID(t, pp10AllSurfaces(t, &pp10ContinuityFixture{http: f}), id)
	target := fxF3TargetFor(t, f, s)
	tenant := f.e.tenant
	db := f.e.st.DB
	prefix := "charter_test_f3_" + tenant + "_"
	aTrace, bTrace := new(fxF3Trace), new(fxF3Trace)
	aPool, aID := fxF3Pool(t, life, f.records, db, prefix+"a", aTrace)
	bPool, bID := fxF3Pool(t, life, f.records, db, prefix+"b", bTrace)
	pPool, pID := fxF3Pool(t, life, db, db, prefix+"p", nil)
	cPool, cID := fxF3Pool(t, life, db, db, prefix+"c", nil)
	bindA := fxF3RequestBinding{"erin", http.MethodPost, pp10SurfaceRevokePath(s)}
	bindB := fxF3RequestBinding{"alice", http.MethodGet, s.Path}
	a, b := fxF3Stack(t, f, aPool, serving), fxF3Stack(t, f, bPool, serving)
	fxF3Receipt(t, "authenticated request/tenant/grant to dedicated pools", map[string]any{
		"tenant": tenant, "grant": s.Grant, "signed_target": target.table + "/" + target.id, "serving_lineage": lineage,
		"A": aID, "A_path": pp10SurfaceRevokePath(s), "A_actor": target.actor, "B": bID, "B_path": s.Path, "B_actor": f.e.users["alice"],
		"P": pID, "C": cID,
	})
	open := fxF3ChainFor(t, f.ctx, operator, tenant, "N baseline signed chain")
	before := fxF3PGFor(t, f.ctx, f, target)
	if !fxF3Baseline(before, open.Head) || open.Head.ActiveLineage != lineage {
		t.Fatal("baseline lacks exact open authority/PG agreement")
	}
	openGate := fxF3Gate(t, f.ctx, f, serving)
	if openGate != records.GateOpenCurrent {
		t.Fatal("race baseline not ready")
	}
	allowBefore := fxF3Allows(t, f.ctx, f, s)
	auditBefore := fxF3Audits(t, f.ctx, f)
	var floor int64
	if len(auditBefore) > 0 {
		floor = auditBefore[len(auditBefore)-1].ID
	}
	var key int32
	fxF3Must(t, db.QueryRow(f.ctx, "SELECT hashtext($1)", tenant).Scan(&key))
	z := fxF3InstallFault(t, life, f, aID, key)
	// Exercise both values via the real serving logins/connection identities
	// before enabling the race. Neither probe updates the authority table.
	for _, armed := range []bool{true, false} {
		z.set(t, f.ctx, armed, floor)
		for _, backend := range []struct {
			pool *pgxpool.Pool
			id   fxF3Backend
		}{{aPool, aID}, {bPool, bID}} {
			var got bool
			var pid uint32
			var role string
			fxF3Must(t, backend.pool.QueryRow(f.ctx, "SELECT armed,pg_backend_pid(),current_user FROM "+z.flag).Scan(&got, &pid, &role))
			if got != armed || pid != backend.id.PID || role != backend.id.Role {
				t.Fatal("abort flag is not reachable by the real serving backend")
			}
		}
	}
	aTrace.reset()
	bTrace.reset()

	prep, stopPrep := context.WithTimeout(f.ctx, 5*time.Second)
	defer stopPrep()
	p := fxF3BeginBlocker(t, prep, life, pPool, db, pID)
	c := fxF3BeginBlocker(t, prep, life, cPool, db, cID)
	p.start(prep, "SELECT pg_advisory_xact_lock(743402,$1)", key)
	fxF3Must(t, p.wait(prep))
	phase2Hook := make(chan int, 1)
	old := records.TransitionFault
	// Only A installs and restores the hook. No hook is installed while A
	// can be stuck on a blocker or a real transport. After the buffered ACK
	// reaches A, only local response decoding/verification precedes the
	// Phase 2 callback. The worker also restores on any rejected ACK path.
	var installed atomic.Bool
	restore := func() {
		if installed.Load() {
			records.TransitionFault = old
			installed.Store(false)
		}
	}
	hookRestored := func() bool { return !installed.Load() }
	life.own(t, "transition_fault_scope", tenant, func() error {
		if !hookRestored() {
			return errors.New("measured transition hook is still installed")
		}
		return nil
	})
	hold := &fxF3Hold{
		base: r.transport, tenant: tenant, arrived: make(chan fxF3Wire, 1), delivered: make(chan fxF3Delivery, 1),
		beforeACK: func() {
			installed.Store(true)
			records.TransitionFault = func(phase int) bool {
				restore()
				phase2Hook <- phase
				return phase == 2
			}
		},
	}
	t.Cleanup(func() {
		hold.mu.Lock()
		closeErr := hold.closeErr
		hold.mu.Unlock()
		if closeErr != nil {
			t.Errorf("F3 held-transport response close error: %v", closeErr)
		}
	})
	sw.Use(hold)
	life.own(t, "serving_transport_hold", tenant, func() error {
		sw.Use(r.transport)
		hold.mu.Lock()
		defer hold.mu.Unlock()
		if hold.intent != nil {
			fxF3Receipt(t, "retained original intent wire", json.RawMessage(hold.intent.raw))
		}
		if hold.terminal != nil {
			fxF3Receipt(t, "retained original Phase 2 wire", json.RawMessage(hold.terminal.raw))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	life.own(t, "request_deadline", tenant, func() error { cancel(); return nil })
	shutdown := func() {
		cancel()
		// Their individual registered callbacks report the exact result.
		_ = p.cleanup(db, pID)
		_ = c.cleanup(db, cID)
	}
	deadline, _ := ctx.Deadline()
	fxF3Receipt(t, "shared five-second request deadline", deadline)
	aReq := fxF3Launch(ctx, a, bindA.Actor, bindA.Method, bindA.Path, restore)
	fxF3OwnRequest(t, life, db, aReq, aID, aTrace, bindA, shutdown, hookRestored, restore)
	fxF3RequirePark(t, ctx, db, "A Phase 1 waits on P", aReq, aReq.done, aID, pID, fxF3Advance, "advisory")
	bReq := fxF3Launch(ctx, b, bindB.Actor, bindB.Method, bindB.Path, nil)
	fxF3OwnRequest(t, life, db, bReq, bID, bTrace, bindB, shutdown, nil, nil)
	fxF3RequirePark(t, ctx, db, "original B tenant row waits on A", bReq, bReq.done, bID, aID, fxF3TenantLock, "")
	c.start(ctx, fxF3Recheck, tenant)
	fxF3RequirePark(t, ctx, db, "C queued on A's tenant recheck key", nil, c.lockDone, cID, aID, fxF3Recheck, "advisory")
	fxF3Must(t, p.release(ctx))
	fxF3Must(t, c.wait(ctx))
	fxF3Receipt(t, "C acquired recheck key", cID)
	fxF3RequirePark(t, ctx, db, "same original B recheck waits on C", bReq, bReq.done, bID, cID, fxF3Recheck, "advisory")
	var wire fxF3Wire
	select {
	case wire = <-hold.arrived:
	case <-aReq.done:
		fxF3Response(t, "A returned before Phase 2 capture", aReq.poll())
		t.Fatal("A never issued its held Phase 2 request")
	case <-ctx.Done():
		t.Fatalf("A never reached held Phase 2: %v", ctx.Err())
	}
	aSQL := aTrace.snapshot()
	fxF3AReadback(t, aSQL, aID, tenant, target, bindA)
	hold.mu.Lock()
	intent := hold.intent
	hold.mu.Unlock()
	if intent == nil || !fxF3SignedAppend(intent.append, r.genesis.DeploymentID, tenant, lineage) ||
		!fxF3SignedAppend(wire.append, r.genesis.DeploymentID, tenant, lineage) ||
		wire.append.Peer.Lineage.Nonce <= intent.append.Peer.Lineage.Nonce {
		t.Fatal("ordinary intent and authority request do not bind the same monotonic serving credential")
	}
	fxF3Receipt(t, "exact signed ordinary intent wire", json.RawMessage(intent.raw))
	fxF3Receipt(t, "exact signed ordinary Phase 2 wire (before dispatch)", json.RawMessage(wire.raw))
	pg1 := fxF3PGFor(t, ctx, f, target)
	pending := fxF3PendingFor(t, pg1, before, target, tenant)
	fxF3BindPending(t, aSQL, aID, bindA, pending)
	// During the serving hold use only the distinct operator, and only
	// read-only head/chain. No serving-client readiness or chain calls here.
	noTerminal := fxF3ChainFor(t, ctx, operator, tenant, "Phase 1 committed, signed intent present, no terminal")
	if !fxF3Structure(open, noTerminal, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, nil) {
		t.Fatal("wrong ordinary intent or no-terminal boundary")
	}
	governing, err := records.GoverningDigest(ctx, db, tenant)
	fxF3Must(t, err)
	if governing != wire.append.GoverningDigest || pending.Governing != "\\x"+wire.append.GoverningDigest.String() || wire.append.Position != pg1.Position {
		t.Fatal("pending row and signed Phase 2 request disagree")
	}
	if !fxF3Transition(wire.append.Payload, target, pending.Intent, pg1.Target) {
		t.Fatal("held Phase 2 request does not bind the independently observed committed target")
	}
	var accepted authority.AppendResponse
	status, ackBody, err := hold.deliver(ctx, sw, wire, func(raw []byte) error {
		if err := json.Unmarshal(raw, &accepted); err != nil {
			return fmt.Errorf("decode actual AC append ACK: %w", err)
		}
		got := accepted.Record
		if got.DeploymentID != r.genesis.DeploymentID || got.DigestOf() != got.Digest || !got.VerifySignature(r.vk) ||
			got.PrevDigest != noTerminal.Records[len(noTerminal.Records)-1].Digest ||
			!fxF3WireMatches(got, wire.append, open.Head.AuthorityHead) ||
			accepted.Head.AuthorityHead != pg1.Position || accepted.Head.AuthorityHeadDigest != got.Digest ||
			accepted.Head.SlotHead != got.Slot {
			return errors.New("actual AC append ACK does not authenticate the original revoke at N+1")
		}
		return nil
	})
	fxF3Receipt(t, "original Phase 2 delivery status", status)
	fxF3Receipt(t, "actual Phase 2 AC response body", string(ackBody))
	fxF3Must(t, err)
	if status != http.StatusOK {
		t.Fatalf("held Phase 2 wire was not accepted: %d", status)
	}
	rec, err := aReq.receive(ctx)
	fxF3Response(t, "A original post-Phase-2 interruption", rec)
	fxF3Must(t, err)
	if !fxF3Body(rec, 503, fxF3Unavailable) {
		t.Fatal("A did not return exact interrupted response")
	}
	if !reflect.DeepEqual(aSQL, aTrace.snapshot()) {
		t.Fatal("A issued unexpected PostgreSQL work after the held post-commit readback")
	}
	select {
	case phase := <-phase2Hook:
		if phase != 2 {
			t.Fatalf("A stopped after phase %d, not Phase 2", phase)
		}
	default:
		t.Fatal("A's Phase 2 callback is missing")
	}
	hold.mu.Lock()
	extra := hold.extra
	hold.mu.Unlock()
	if extra != 0 {
		t.Fatalf("serving credential attempted %d additional requests during hold", extra)
	}
	phase2 := fxF3ChainFor(t, ctx, operator, tenant, "Phase 2 signed authority head N+1")
	if !fxF3Structure(open, phase2, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, &wire.append) {
		t.Fatal("wrong signed ordinary terminal")
	}
	if !reflect.DeepEqual(accepted.Record, phase2.Records[len(phase2.Records)-1]) {
		t.Fatal("actual signed AC acknowledgement differs from the persisted signed revoke")
	}
	// These are structural controls only. Authentication used real signed
	// chain bytes above, including the independent control fixture.
	if fxF3Structure(open, noTerminal, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, &wire.append) ||
		fxF3Structure(open, phase2, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, nil) {
		t.Fatal("structural observer accepted an early/missing terminal")
	}
	earlyTerminal := noTerminal
	earlyTerminal.Records = append([]authority.Record(nil), noTerminal.Records...)
	earlyTerminal.Records[len(open.Records)] = phase2.Records[len(open.Records)+1]
	fxF3Receipt(t, "structural negative control copied early terminal", earlyTerminal.Records[len(open.Records)])
	if fxF3Structure(open, earlyTerminal, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, nil) {
		t.Fatal("structural observer accepted a terminal in the intent slot")
	}
	changedIntent := phase2
	changedIntent.Records = append([]authority.Record(nil), phase2.Records...)
	changedIntent.Records[len(open.Records)].Payload = json.RawMessage(`{"intent_id":"mismatched","transition":{}}`)
	changedTerminal := phase2
	changedTerminal.Records = append([]authority.Record(nil), phase2.Records...)
	changedTerminal.Records[len(open.Records)+1].PrevDigest = open.Records[len(open.Records)-1].Digest
	fxF3Receipt(t, "structural negative control mismatched intent", changedIntent.Records[len(open.Records)])
	fxF3Receipt(t, "structural negative control mismatched terminal", changedTerminal.Records[len(open.Records)+1])
	if fxF3Structure(open, changedIntent, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, &wire.append) ||
		fxF3Structure(open, changedTerminal, tenant, target, pending.Intent, before.Target, pg1.Target, intent.append, &wire.append) {
		t.Fatal("structural observer accepted a mismatch")
	}
	// Keep the real signed chain and wire unchanged. A positive but
	// different revocation time must not match the independently observed
	// image, even though a revoked/not-revoked predicate would accept it.
	different := make(fxF3Image, len(pg1.Target))
	for key, value := range pg1.Target {
		different[key] = value
	}
	different["revoked_at"] = json.RawMessage("1.000000")
	fxF3Receipt(t, "structural negative control wrong independently expected post-image", different)
	if bytes.Equal(different["revoked_at"], pg1.Target["revoked_at"]) ||
		fxF3Structure(open, phase2, tenant, target, pending.Intent, before.Target, different, intent.append, &wire.append) {
		t.Fatal("structural observer did not distinguish the exact post-image from another revoked row")
	}
	pg2 := fxF3PGFor(t, ctx, f, target)
	if !reflect.DeepEqual(pg1, pg2) {
		t.Fatal("Phase 2 did not leave exact Phase 1 image pending")
	}
	want := fxF3Readiness{records.GateClosedTransition, before.Position + 1, phase2.Records[len(phase2.Records)-1].Digest}
	if !fxF3MatchReady(fxF3Ready(fxF3Gate(t, ctx, f, serving), phase2.Head), want) ||
		fxF3MatchReady(fxF3Ready(openGate, open.Head), want) {
		t.Fatal("direct gate/head predicate is insensitive or not closed at Phase 2")
	}
	armed := z.set(t, ctx, true, floor)
	if fxF3Ready(fxF3Gate(t, ctx, f, serving), phase2.Head) != want {
		t.Fatal("arming resolver-only fault changed gate classification")
	}
	fxF3RequirePark(t, ctx, db, "Phase 2 pending: original B still held by C", bReq, bReq.done, bID, cID, fxF3Recheck, "advisory")
	var releaseAt time.Time
	fxF3Must(t, db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&releaseAt))
	fxF3Receipt(t, "immediately before releasing C", releaseAt)
	fxF3Must(t, c.release(ctx))
	rec, err = bReq.receive(ctx)
	fxF3Response(t, "original B", rec)
	bSQL := bTrace.snapshot()
	if rec != nil {
		fxF3Receipt(t, "original B SQL receipt", bSQL)
	}
	fxF3Must(t, err)
	var returnedAt time.Time
	fxF3Must(t, db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&returnedAt))
	fxF3BodyControl(t, rec, 503, fxF3Unavailable)
	allowAfter := fxF3Allows(t, ctx, f, s)
	auditAfter := fxF3Audits(t, ctx, f)
	fxF3Receipt(t, "original B scoped allow ID sets", [][]int64{allowBefore, allowAfter})
	fxF3Receipt(t, "original B tenant-wide audit ID sets", [][]fxF3AuditRow{auditBefore, auditAfter})
	audit, ok := fxF3Unknown(auditBefore, auditAfter, tenant, phase2.Head)
	if !ok || !fxF3Zero(allowBefore, allowAfter) {
		t.Fatal("original B did not commit exactly one attributed unknown and zero allows")
	}
	events, err := logWindow.retain(t, ctx, z.marker)
	fxF3Must(t, err)
	fxF3ProveAbort(t, ctx, db, bID, z, events, bSQL, bindB, audit, armed, releaseAt, returnedAt, pg2, want.Digest)
	end := fxF3ChainFor(t, ctx, operator, tenant, "unchanged post-release signed chain")
	if !reflect.DeepEqual(phase2, end) || !reflect.DeepEqual(pg2, fxF3PGFor(t, ctx, f, target)) ||
		fxF3Ready(fxF3Gate(t, ctx, f, serving), end.Head) != want {
		t.Fatal("resolver altered pending state, acknowledgement, authority, or direct readiness")
	}
	z.set(t, ctx, false, floor)
	fxF3Must(t, ctx.Err())
}

func fxF3Row(t *testing.T, r *drillRig) string {
	life := fxF3NewLifecycle(t, r)
	logDB := fxF3StartServerLog(t, r, life)
	// Constructed exactly like drillRig.operatorClient without calling it,
	// so the base package's unused-diagnostic set stays identical.
	operator := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport).WithOperator(r.op)
	for _, id := range []string{"M", "I", "L", "A"} {
		if !t.Run(id, func(t *testing.T) {
			if !t.Run("independent-controls", func(t *testing.T) {
				t.Cleanup(func() {
					if t.Failed() {
						ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						fxF3LogTail(t, ctx, logDB, filepath.Join(filepath.Dir(r.results), "fx-f3-"+id+"-controls-postgresql.log"))
					}
				})
				fxF3Controls(t, r, life, logDB, operator, id)
			}) {
				t.Fatal("independent sensitivity controls failed")
			}
			t.Run("original-request-race", func(t *testing.T) { fxF3Race(t, r, life, operator, id, logDB) })
		}) {
			t.Fatalf("%s did not qualify", id)
		}
	}
	return "four isolated real same-grant Phase-2-pending interleavings, exact gate refusals, committed unknown and zero allows, verified chain and post-gate resolver rollback with retained PostgreSQL server log"
}
