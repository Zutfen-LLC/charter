//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-APPROVE-ROLLBACK", fxF5Row})
}

const (
	fxF5Unavailable = "{\"error\":\"unavailable\"}\n"
	fxF5TenantSQL   = "SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE"
	fxF5TargetTable = "synthetic_inspection_requests"
	fxF5Lifetime    = 1800
)

func fxF5Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fxF5Check(t *testing.T, b bool, msg string) {
	t.Helper()
	if !b {
		t.Fatal(msg)
	}
}

func fxF5JSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	fxF5Must(t, err)
	return b
}

func fxF5Receipt(t *testing.T, label string, v any) {
	t.Helper()
	t.Logf("FX_F5 %s %s", label, fxF5JSON(t, v))
}

func fxF5Decode[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	fxF5Must(t, json.Unmarshal(raw, &v))
	return v
}

type fxF5Chain struct {
	Head    authority.HeadInfo
	Records []authority.Record
}

func fxF5Verify(c *authority.Client, tenant string, s fxF5Chain) error {
	if err := c.VerifyChain(s.Records, s.Head); err != nil {
		return err
	}
	if len(s.Records) == 0 || uint64(len(s.Records)) != s.Head.SlotHead || s.Records[0].PrevDigest != s.Head.GenesisDigest {
		return errors.New("chain is not complete from slot 1 to the reported head")
	}
	positioned := s.Head.GenesisDigest
	for i, r := range s.Records {
		if r.TenantID != tenant || r.Slot != uint64(i+1) {
			return errors.New("wrong tenant or noncontiguous slot")
		}
		if r.Kind.IsAuthority() {
			positioned = r.Digest
		}
	}
	if positioned != s.Head.AuthorityHeadDigest {
		return errors.New("wrong positioned head digest")
	}
	return nil
}

func fxF5ReadChain(t *testing.T, ctx context.Context, c *authority.Client, tenant, label string) fxF5Chain {
	t.Helper()
	h, err := c.Head(ctx, tenant)
	fxF5Must(t, err)
	chain, err := c.Chain(ctx, tenant, 0)
	fxF5Must(t, err)
	s := fxF5Chain{h, chain}
	fxF5Must(t, fxF5Verify(c, tenant, s))
	fxF5Receipt(t, label, s)
	return s
}

func (s fxF5Chain) last() authority.Record { return s.Records[len(s.Records)-1] }

func fxF5Extend(t *testing.T, before, after fxF5Chain, n int) {
	t.Helper()
	fxF5Check(t, len(after.Records) == len(before.Records)+n, "unexpected chain suffix length")
	fxF5Check(t, reflect.DeepEqual(before.Records, after.Records[:len(before.Records)]), "changed previously verified chain prefix")
}

type fxF5Wire struct {
	Request       authority.AppendRequest
	Signed, Reply []byte
	Status        int
	AcceptedAt    time.Time
	Err           string
}

// The exact signed request is sent once over the real pinned transport. Its
// successful reply is read and retained, then withheld from the client until
// the named PostgreSQL park is observed. No serving-key call is forwarded
// in that interval. The separately authenticated operator may read Head/Chain.
type fxF5Hold struct {
	base     http.RoundTripper
	mu       sync.Mutex
	captured bool
	extra    int
	arrived  chan fxF5Wire
	release  chan struct{}
	lost     chan time.Time
	once     sync.Once
}

func (h *fxF5Hold) end() { h.once.Do(func() { close(h.release) }) }

func (h *fxF5Hold) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.captured {
		select {
		case <-h.release:
			h.mu.Unlock()
			return h.base.RoundTrip(req)
		default:
			h.extra++
			h.mu.Unlock()
			return nil, errors.New("F5 serving credential already holds its intent")
		}
	}
	if req.URL.Path != "/append" {
		h.mu.Unlock()
		return h.base.RoundTrip(req)
	}
	h.captured = true
	h.mu.Unlock()
	var w fxF5Wire
	var err error
	w.Signed, err = io.ReadAll(req.Body)
	err = errors.Join(err, req.Body.Close())
	if err == nil {
		err = json.Unmarshal(w.Signed, &w.Request)
	}
	if err == nil && (w.Request.Kind != authority.KindIntent || w.Request.Peer.Lineage == nil || w.Request.Peer.Operator != nil) {
		err = errors.New("expected a genuine lineage-signed Phase-0 intent")
	}
	if err == nil {
		// Use a fresh forwarding context without extending the actual
		// transition's deadline or mutating the signed request body.
		forward, cancel := context.WithCancel(req.Context())
		defer cancel()
		wire := req.Clone(forward)
		wire.Body = io.NopCloser(bytes.NewReader(w.Signed))
		var resp *http.Response
		resp, err = h.base.RoundTrip(wire)
		if resp != nil {
			w.Status = resp.StatusCode
			if resp.Body == nil {
				err = errors.Join(err, errors.New("accepted append response has no body"))
			} else {
				// Copy and close on this path before holding the result. Only bytes,
				// never a live response body, cross the barrier.
				var readErr error
				w.Reply, readErr = io.ReadAll(resp.Body)
				err = errors.Join(err, readErr, resp.Body.Close())
			}
		}
		if err == nil && (w.Status < 200 || w.Status >= 300) {
			err = fmt.Errorf("Phase-0 append did not return 2xx: %d", w.Status)
		}
	}
	w.AcceptedAt = time.Now().UTC()
	if err != nil {
		w.Err = err.Error()
	}
	h.arrived <- w
	if err != nil {
		return nil, err
	}
	select {
	case <-h.release:
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		h.lost <- time.Now().UTC()
		return nil, errors.New("F5 lost the already accepted approve-intent response")
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

type fxF5RequestKey struct{}

// Passively record only the chain response bytes actually read by the
// serving client. The original signed request and transport are unchanged.
type fxF5ChainRead struct {
	Worker          string
	Started, Closed time.Time
	Status          int
	Request         authority.ChainRequest
	Records         []authority.Record
	Error           string
}
type fxF5ChainObserver struct {
	base  http.RoundTripper
	mu    sync.Mutex
	reads []fxF5ChainRead
}
type fxF5ObservedBody struct {
	io.Reader
	close func() error
}

func (b *fxF5ObservedBody) Close() error { return b.close() }

func (o *fxF5ChainObserver) RoundTrip(req *http.Request) (*http.Response, error) {
	id, _ := req.Context().Value(fxF5RequestKey{}).(string)
	if id == "" || req.Method != http.MethodPost || req.URL.Path != "/chain" {
		return o.base.RoundTrip(req)
	}
	observation := fxF5ChainRead{Worker: id, Started: time.Now().UTC()}
	var requestErr error
	if req.GetBody == nil {
		requestErr = errors.New("no local copy of signed chain request")
	} else {
		copyBody, err := req.GetBody()
		requestErr = err
		if err == nil {
			requestErr = errors.Join(json.NewDecoder(copyBody).Decode(&observation.Request), copyBody.Close())
		}
	}
	record := func(err error) {
		observation.Closed = time.Now().UTC()
		if err != nil {
			observation.Error = err.Error()
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		o.reads = append(o.reads, observation)
	}
	resp, err := o.base.RoundTrip(req)
	if resp == nil || resp.Body == nil || err != nil {
		record(errors.Join(requestErr, err, errors.New("chain response body unavailable")))
		return resp, err
	}
	observation.Status = resp.StatusCode
	original := resp.Body
	var captured bytes.Buffer
	var once sync.Once
	var closeErr error
	resp.Body = &fxF5ObservedBody{Reader: io.TeeReader(original, &captured), close: func() error {
		once.Do(func() {
			closeErr = original.Close()
			var out struct {
				Records []authority.Record `json:"records"`
			}
			decodeErr := json.Unmarshal(captured.Bytes(), &out)
			observation.Records = out.Records
			record(errors.Join(requestErr, decodeErr, closeErr))
		})
		return closeErr
	}}
	return resp, nil
}

func (o *fxF5ChainObserver) require(t *testing.T, c *authority.Client, request, tenant, target, actor, intent string,
	lineage authority.Digest, barrierAt, pendingReadAt time.Time, accepted fxF5Chain, signed authority.Record, applied []byte) {
	t.Helper()
	o.mu.Lock()
	var matched []fxF5ChainRead
	for _, r := range o.reads {
		if r.Worker == request {
			matched = append(matched, r)
		}
	}
	o.mu.Unlock()
	fxF5Receipt(t, "passive serving resolver chain read", struct {
		Worker        string
		PendingReadAt time.Time
		Reads         []fxF5ChainRead
	}{request, pendingReadAt, matched})
	fxF5Check(t, len(matched) == 1, "expected exactly one chain exchange from this HTTP worker")
	got := matched[0]
	fxF5Check(t, !pendingReadAt.IsZero() && !got.Started.Before(barrierAt) && !got.Started.Before(pendingReadAt) &&
		!got.Closed.Before(got.Started) && got.Status == http.StatusOK && got.Error == "" &&
		got.Request.TenantID == tenant && got.Request.SinceSlot == 0 && got.Request.Peer.Operator == nil &&
		got.Request.Peer.Lineage != nil && got.Request.Peer.Lineage.Lineage() == lineage,
		"missing successful authenticated serving chain read after resolver pending SQL")
	observed := fxF5Chain{Head: accepted.Head, Records: got.Records}
	fxF5Must(t, fxF5Verify(c, tenant, observed))
	fxF5Check(t, reflect.DeepEqual(got.Records, accepted.Records) &&
		fxF5Outstanding(observed, signed, tenant, target, actor, intent, applied),
		"resolver chain read did not contain the exact signed unresolved approve intent for H")
}

type fxF5Worker struct {
	id       string
	cancel   context.CancelFunc
	result   chan *httptest.ResponseRecorder
	done     chan struct{}
	taken    bool
	response *httptest.ResponseRecorder
}

func fxF5Launch(t *testing.T, ctx context.Context, custody *fxF5Custody, finish func() error, f *membershipHTTP, actor, method, path, body string) *fxF5Worker {
	t.Helper()
	id := fxF5Suffix(t)
	ctx, cancel := context.WithCancel(context.WithValue(ctx, fxF5RequestKey{}, id))
	fxF5Receipt(t, "unique HTTP request binding", struct{ ID, Tenant, Actor, Method, Path, Pool string }{
		id, f.e.tenant, f.e.users[actor], method, path, f.records.Config().ConnConfig.RuntimeParams["application_name"],
	})
	w := &fxF5Worker{id: id, cancel: cancel, result: make(chan *httptest.ResponseRecorder, 1), done: make(chan struct{})}
	custody.acquire("go_http_worker", id, func() error {
		err := finish()
		select {
		case <-w.done:
			if w.poll() == nil {
				return errors.Join(err, errors.New("joined worker did not yield its original response"))
			}
			return err
		default:
			return errors.Join(err, errors.New("owned worker not joined"))
		}
	})
	go func() {
		defer close(w.done)
		w.result <- f.send(ctx, actor, method, path, body)
	}()
	return w
}

func (w *fxF5Worker) poll() *httptest.ResponseRecorder {
	if !w.taken {
		select {
		case w.response = <-w.result:
			w.taken = true
		default:
		}
	}
	return w.response
}

func (w *fxF5Worker) join(ctx context.Context) (*httptest.ResponseRecorder, error) {
	finished := func() (*httptest.ResponseRecorder, error) {
		if response := w.poll(); response != nil {
			return response, nil
		}
		return nil, errors.New("HTTP worker terminated without a response")
	}
	select {
	case <-w.done:
		return finished()
	case <-ctx.Done():
		select {
		case <-w.done:
			return finished()
		default:
			return w.poll(), ctx.Err()
		}
	}
}

type fxF5Backend struct {
	PID                 int32
	Started             time.Time
	Database, Role, App string
}

// If cancellation does not return every worker, take a fresh inventory using
// the independent admin connection. Signal only exact sessions on the known
// pgA postmaster, for a transaction-created role OID and its dedicated app.
func fxF5TerminateHung(t *testing.T, admin *pgxpool.Pool, engine fxF5Engine, owned map[string]uint32, pools ...*pgxpool.Pool) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var system, database string
	var started time.Time
	err := admin.QueryRow(ctx, `SELECT system_identifier::text,current_database(),pg_postmaster_start_time()
   FROM pg_control_system()`).Scan(&system, &database, &started)
	if err != nil || system != engine.System || database != engine.Database || !started.Equal(engine.Started) {
		return fmt.Errorf("refusing worker termination on an unbound pgA postmaster: %v", err)
	}
	var failures error
	for _, pool := range pools {
		cfg := pool.Config().ConnConfig
		app, role := cfg.RuntimeParams["application_name"], cfg.User
		oid := owned[role]
		if oid == 0 || app == "" || role == engine.Admin {
			failures = errors.Join(failures, errors.New("refusing worker termination for unowned pool"))
			continue
		}
		rows, err := admin.Query(ctx, `SELECT pid,backend_start FROM pg_stat_activity
    WHERE datname=$1 AND usename=$2 AND usesysid=$3 AND application_name=$4
    AND backend_type='client backend' AND pid<>pg_backend_pid() ORDER BY pid`, database, role, oid, app)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("inventory exact hung worker endpoints: %w", err))
			continue
		}
		var candidates []fxF5Backend
		for rows.Next() {
			b := fxF5Backend{Database: database, Role: role, App: app}
			if err = rows.Scan(&b.PID, &b.Started); err != nil {
				break
			}
			candidates = append(candidates, b)
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("cannot prove worker fallback inventory: %w", err))
			continue
		}
		for _, b := range candidates {
			var terminated bool
			err := admin.QueryRow(ctx, `SELECT pg_terminate_backend(pid,750) FROM pg_stat_activity
     WHERE pid=$1 AND backend_start=$2 AND datname=$3 AND usename=$4 AND application_name=$5
       AND usesysid=$6 AND backend_type='client backend' AND pid<>pg_backend_pid()`,
				b.PID, b.Started, b.Database, b.Role, b.App, oid).Scan(&terminated)
			fxF5Receipt(t, "owned-only join fallback", struct {
				Backend    fxF5Backend
				OID        uint32
				Terminated bool
				Error      string
			}{
				b, oid, terminated, fmt.Sprint(err),
			})
			// The worker could exit between inventory and termination. Only the
			// subsequent explicit join qualifies cleanup in that case.
			if err != nil && !errors.Is(err, pgx.ErrNoRows) || err == nil && !terminated {
				failures = errors.Join(failures, fmt.Errorf("exact backend termination did not complete for %d: %v", b.PID, err))
			}
		}
	}
	return failures
}

func fxF5CleanupWorkers(t *testing.T, admin *pgxpool.Pool, engine fxF5Engine, owned map[string]uint32,
	workers []*fxF5Worker, pools ...*pgxpool.Pool) error {
	t.Helper()
	for _, w := range workers {
		if w != nil {
			w.cancel()
		}
	}
	join := func(timeout time.Duration) []*fxF5Worker {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var remaining []*fxF5Worker
		for _, w := range workers {
			if w == nil {
				continue
			}
			resp, err := w.join(ctx)
			fxF5Recorder(t, "cleanup exact worker response "+w.id, resp)
			if err != nil {
				remaining = append(remaining, w)
			}
		}
		return remaining
	}
	if len(join(2*time.Second)) == 0 {
		return nil
	}
	failures := fxF5TerminateHung(t, admin, engine, owned, pools...)
	for _, w := range join(3 * time.Second) {
		failures = errors.Join(failures, fmt.Errorf("worker %s not joined after bounded owned-backend fallback", w.id))
	}
	return failures
}

type fxF5Park struct {
	Worker, Blocker            fxF5Backend
	Query, WaitType, WaitEvent string
	BlockingPIDs               []int32
	ObservedAt                 time.Time
}

type fxF5WaitResult struct {
	Parked          *fxF5Park
	AlreadyReturned *httptest.ResponseRecorder
}

// F5 needs backend-start and database identity in addition to the application
// and role. The test goroutine owns every result, on success and on error.
// event == "advisory" selects the advisory boundary; event == "" selects
// the tenant-row boundary, which may report transactionid or tuple locking.
func fxF5Wait(ctx context.Context, db *pgxpool.Pool, w *fxF5Worker, worker, blocker fxF5Backend, query, event string) (out fxF5WaitResult, err error) {
	defer func() {
		if r := w.poll(); r != nil {
			out.Parked = nil
			out.AlreadyReturned = r
		}
	}()
	if worker.PID == blocker.PID || worker.Database != blocker.Database || worker.Role != blocker.Role || worker.App == blocker.App {
		return out, errors.New("invalid dedicated worker/blocker binding")
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if w.poll() != nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		p := fxF5Park{Worker: worker, Blocker: blocker}
		var state, blockerState, bq string
		var blockerHasXact bool
		var wc, bc int
		err := db.QueryRow(ctx, `SELECT a.state,b.state,b.xact_start IS NOT NULL,b.query,a.query,
			coalesce(a.wait_event_type,''),coalesce(a.wait_event,''),pg_blocking_pids(a.pid),clock_timestamp(),
			(SELECT count(*) FROM pg_stat_activity WHERE application_name=$5),
			(SELECT count(*) FROM pg_stat_activity WHERE application_name=$8)
			FROM pg_stat_activity a CROSS JOIN pg_stat_activity b
			WHERE a.pid=$1 AND a.backend_start=$2 AND a.datname=$3 AND a.usename=$4 AND a.application_name=$5
			AND b.pid=$6 AND b.backend_start=$7 AND b.datname=$3 AND b.usename=$4 AND b.application_name=$8`,
			worker.PID, worker.Started, worker.Database, worker.Role, worker.App, blocker.PID, blocker.Started, blocker.App).
			Scan(&state, &blockerState, &blockerHasXact, &bq, &p.Query, &p.WaitType, &p.WaitEvent, &p.BlockingPIDs, &p.ObservedAt, &wc, &bc)
		if err != nil {
			return out, fmt.Errorf("observe exact backend identities: %w", err)
		}
		if wc != 1 || bc != 1 || blockerState != "idle in transaction" || !blockerHasXact || bq == "" {
			return out, errors.New("ambiguous identity or A no longer holds its in-flight transaction")
		}
		if state == "active" && p.Query == query && p.WaitType == "Lock" &&
			((event == "advisory" && p.WaitEvent == "advisory") ||
				(event == "" && (p.WaitEvent == "transactionid" || p.WaitEvent == "tuple"))) {
			if len(p.BlockingPIDs) != 1 || p.BlockingPIDs[0] != blocker.PID {
				return out, fmt.Errorf("unexpected blocking PID set %v", p.BlockingPIDs)
			}
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			out.Parked = &p
			return out, nil
		}
		select {
		case <-w.done:
			if w.poll() != nil {
				return out, nil
			}
			return out, errors.New("worker completed without delivering a response")
		case <-ctx.Done():
			return out, ctx.Err()
		case <-tick.C:
		}
	}
}

func fxF5RejectEarly(t *testing.T, r *httptest.ResponseRecorder, observationErr error) {
	t.Helper()
	if r == nil {
		return
	}
	fxF5Recorder(t, "already_returned original B, non-qualifying contention", r)
	if fxF5Body(r, http.StatusServiceUnavailable, fxF5Unavailable) {
		t.Fatalf("exact early 503 retained, no qualifying park: %v", observationErr)
	}
	t.Fatalf("unexpected original B outcome before releasing qualifying park: %v", observationErr)
}

type fxF5Statement struct {
	PID                         uint32
	SQL, Tag, SQLState, Request string
	TenantArgument              bool
	At                          time.Time
}
type fxF5Trace struct {
	tenant      string
	mu          sync.Mutex
	entries     []fxF5Statement
	active      map[uint32]fxF5Statement
	transaction map[uint32]string
}
type fxF5TraceKey struct{}

func (tr *fxF5Trace) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	request, _ := ctx.Value(fxF5RequestKey{}).(string)
	s := fxF5Statement{PID: c.PgConn().PID(), SQL: d.SQL, Request: request}
	if len(d.Args) > 0 {
		arg, _ := d.Args[0].(string)
		s.TenantArgument = arg == tr.tenant
	}
	tr.mu.Lock()
	if tr.active == nil {
		tr.active = make(map[uint32]fxF5Statement)
	}
	if tr.transaction == nil {
		tr.transaction = make(map[uint32]string)
	}
	// Production's deferred rollback deliberately uses a background context.
	// Attribute only that exact terminal to the measured BEGIN on this PID.
	if s.Request == "" && strings.EqualFold(s.SQL, "rollback") {
		s.Request = tr.transaction[s.PID]
	}
	tr.active[s.PID] = s
	tr.mu.Unlock()
	return context.WithValue(ctx, fxF5TraceKey{}, s)
}

func (tr *fxF5Trace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	s, _ := ctx.Value(fxF5TraceKey{}).(fxF5Statement)
	s.At, s.Tag = time.Now().UTC(), d.CommandTag.String()
	if d.Err != nil {
		s.SQLState = "non-SQL error"
		var e *pgconn.PgError
		if errors.As(d.Err, &e) {
			s.SQLState = e.Code
		}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.entries = append(tr.entries, s)
	delete(tr.active, s.PID)
	switch s.Tag {
	case "BEGIN":
		tr.transaction[s.PID] = s.Request
	case "COMMIT", "ROLLBACK":
		delete(tr.transaction, s.PID)
	}
}

func (tr *fxF5Trace) activeTenantFence(pid int32, request string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	q, ok := tr.active[uint32(pid)]
	return ok && request != "" && q.Request == request && q.SQL == fxF5TenantSQL && q.TenantArgument
}

func (tr *fxF5Trace) snapshot() []fxF5Statement {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return slices.Clone(tr.entries)
}

func fxF5Transaction(t *testing.T, trace []fxF5Statement, backend fxF5Backend, request, tag string) time.Time {
	t.Helper()
	fxF5Receipt(t, "complete request SQL trace including post-commit work", struct {
		Backend    fxF5Backend
		Request    string
		Statements []fxF5Statement
	}{backend, request, trace})
	lock, end, pendingRead, refusalWrite := -1, -1, -1, -1
	for i, q := range trace {
		fxF5Check(t, request != "" && q.Request == request && q.PID == uint32(backend.PID),
			"dedicated request SQL escaped its exact request/backend binding")
		fxF5Check(t, q.SQLState == "", "request SQL failed on the measured path")
		if q.SQL == fxF5TenantSQL {
			fxF5Check(t, lock < 0 && q.TenantArgument, "unexpected additional or foreign tenant lock")
			lock = i
		}
		if strings.HasPrefix(q.SQL, "INSERT INTO synthetic_recovery_audit") && q.TenantArgument {
			refusalWrite = i
		}
		if q.Tag == tag {
			fxF5Check(t, lock >= 0 && end < 0, "ambiguous request transaction terminal")
			end = i
		}
		if end >= 0 && strings.Contains(q.SQL, "FROM synthetic_authority_pending WHERE tenant_id=$1 ORDER BY position") && q.TenantArgument {
			pendingRead = i
		}
	}
	fxF5Check(t, lock >= 0 && end > lock, "missing exact tenant fence and transaction terminal on the request backend")
	if tag == "COMMIT" {
		fxF5Check(t, refusalWrite > lock && refusalWrite < end && pendingRead > end,
			"missing in-transaction refusal audit or same-backend post-commit ordinary resolver pending-table read")
		return trace[pendingRead].At
	} else {
		fxF5Check(t, end == len(trace)-1, "unexpected SQL after measured approve rollback")
	}
	return time.Time{}
}

func fxF5Recorder(t *testing.T, label string, r *httptest.ResponseRecorder) {
	t.Helper()
	if r != nil {
		fxF5Receipt(t, label, struct {
			Status  int
			Headers http.Header
			Body    string
		}{r.Code, r.Header(), r.Body.String()})
	}
}

func fxF5Body(r *httptest.ResponseRecorder, status int, body string) bool {
	if r == nil || r.Code != status || r.Header().Get("Cache-Control") != "no-store" || r.Body.String() != body {
		return false
	}
	if status == http.StatusServiceUnavailable {
		h := r.Header()
		return len(h) == 3 && slices.Equal(h.Values("Cache-Control"), []string{"no-store"}) &&
			slices.Equal(h.Values("Content-Type"), []string{"application/json"}) &&
			slices.Equal(h.Values("X-Content-Type-Options"), []string{"nosniff"})
	}
	return true
}

func fxF5BodyControl(t *testing.T, label string, r *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	fxF5Recorder(t, label, r)
	fxF5Check(t, fxF5Body(r, status, want), "wrong exact status, no-store or raw body")
	x := httptest.NewRecorder()
	x.Code = r.Code
	for key, values := range r.Header().Clone() {
		x.Header()[key] = values
	}
	cut := strings.LastIndex(want, "}")
	fxF5Check(t, cut > 0, "raw body sensitivity fixture lacks an object")
	_, err := x.Body.WriteString(want[:cut] + `,"gate_state":"synthetic-extra-protected-field"` + want[cut:])
	fxF5Must(t, err)
	fxF5Check(t, !fxF5Body(x, status, want), "raw-body comparator accepted an additional field")
	fxF5Recorder(t, label+" rejected copied extra field", x)
	if status == http.StatusServiceUnavailable {
		x.Body.Reset()
		_, err = x.Body.WriteString(want)
		fxF5Must(t, err)
		x.Header().Set("X-Gate-State", "synthetic-extra-state")
		fxF5Check(t, !fxF5Body(x, status, want), "sanitized-response comparator accepted an extra diagnostic header")
		fxF5Recorder(t, label+" rejected copied diagnostic header", x)
	}
}

type fxF5Role struct {
	Name                                string
	OID                                 uint32
	ConnLimit                           int
	ValidUntil                          *time.Time
	Login, Connect, Inherit, Privileged bool
	Membership                          json.RawMessage
}

func fxF5RoleInfo(ctx context.Context, db *pgxpool.Pool, role string) (fxF5Role, error) {
	var r fxF5Role
	err := db.QueryRow(ctx, `WITH RECURSIVE reach(oid) AS (
		SELECT oid FROM pg_roles WHERE rolname=$1
		UNION SELECT m.roleid FROM pg_auth_members m JOIN reach a ON m.member=a.oid
	)
	SELECT r.rolname,r.oid,r.rolconnlimit,r.rolvaliduntil,r.rolcanlogin,has_database_privilege(r.oid,current_database(),'CONNECT'),r.rolinherit,
		r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls,
		(SELECT coalesce(jsonb_agg(jsonb_build_object('member',u.rolname,'role',p.rolname,'role_oid',(p.oid)::bigint,
			'login',p.rolcanlogin,'connect',has_database_privilege(p.oid,current_database(),'CONNECT'),
			'admin',m.admin_option,'inherit',m.inherit_option,'set',m.set_option) ORDER BY u.rolname,p.rolname),'[]')
			FROM pg_auth_members m JOIN pg_roles p ON p.oid=m.roleid JOIN pg_roles u ON u.oid=m.member
			WHERE m.member IN (SELECT oid FROM reach) OR m.roleid=r.oid)
	FROM pg_roles r WHERE r.rolname=$1`, role).Scan(&r.Name, &r.OID, &r.ConnLimit, &r.ValidUntil, &r.Login, &r.Connect, &r.Inherit, &r.Privileged, &r.Membership)
	return r, err
}

type fxF5Membership struct {
	Member, Role                        string
	RoleOID                             uint32 `json:"role_oid"`
	Login, Connect, Admin, Inherit, Set bool
}

type fxF5PoolBinding struct {
	Use, Host, Database, Schema, User, Application string
	Port                                           uint16
	MaxConns                                       int32
}

func fxF5Binding(use string, p *pgxpool.Pool) fxF5PoolBinding {
	c := p.Config()
	w := c.ConnConfig
	return fxF5PoolBinding{use, w.Host, w.Database, w.RuntimeParams["search_path"], w.User, w.RuntimeParams["application_name"], w.Port, c.MaxConns}
}

type fxF5Engine struct {
	Database, System, Schema, Admin string
	AdminOID                        uint32
	Started                         time.Time
}

func fxF5EngineInfo(t *testing.T, ctx context.Context, db *pgxpool.Pool) fxF5Engine {
	t.Helper()
	var e fxF5Engine
	fxF5Must(t, db.QueryRow(ctx, `SELECT current_database(),system_identifier::text,current_schema(),
		session_user::text,session_user::regrole::oid,pg_postmaster_start_time() FROM pg_control_system()`).
		Scan(&e.Database, &e.System, &e.Schema, &e.Admin, &e.AdminOID, &e.Started))
	return e
}

// Bind pgA before creating anything in it. The controller provides the
// database identity and source receipts, and owns all external resources.
func fxF5DriverIdentity(t *testing.T, ctx context.Context, r *drillRig, custody *fxF5Custody) (fxF5Engine, *pgxpool.Config) {
	t.Helper()
	dir := filepath.Dir(r.results)
	raw, err := os.ReadFile(filepath.Join(dir, "database-preflight.json"))
	fxF5Must(t, err)
	dbs := fxF5Decode[map[string]struct {
		Database string `json:"database"`
		System   string `json:"system_identifier"`
	}](t, raw)
	digits := regexp.MustCompile(`^[0-9]+$`)
	fxF5Check(t, len(dbs) == 2 && dbs["pgA"].Database == "charter" && dbs["pgB"].Database == "charter" &&
		digits.MatchString(dbs["pgA"].System) && digits.MatchString(dbs["pgB"].System) && dbs["pgB"].System != dbs["pgA"].System,
		"invalid controller pgA/pgB identity receipt")
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "source-manifest.json"))
	fxF5Must(t, err)
	manifest := fxF5Decode[struct {
		Schema   string `json:"schema"`
		Producer string `json:"producer_sha"`
		Tree     string `json:"tree_oid"`
	}](t, manifestBytes)
	producer := os.Getenv("PP10_PRODUCER_SHA")
	oid := regexp.MustCompile(`^[0-9a-f]{40}$`)
	fxF5Check(t, oid.MatchString(producer) && producer == os.Getenv("PP10_EXPECT_SOURCE_HEAD") &&
		manifest.Schema == "pp10-source-snapshot-v1" && manifest.Producer == producer && oid.MatchString(manifest.Tree), "source producer or tree mismatch")
	dsn := os.Getenv("CHARTER_TEST_DATABASE_URL")
	fxF5Check(t, dsn != "", "missing explicitly configured pgA DSN")
	cfg, err := pgxpool.ParseConfig(dsn)
	fxF5Check(t, err == nil, "cannot parse configured pgA DSN")
	c := cfg.ConnConfig.Copy()
	fxF5Check(t, c.Database == dbs["pgA"].Database && c.User == "charter" && len(c.Fallbacks) == 0 &&
		c.RuntimeParams["role"] == "" && c.RuntimeParams["options"] == "", "configured single pgA endpoint is not the expected database and principal")
	c.RuntimeParams["search_path"] = "pg_catalog"
	c.RuntimeParams["default_transaction_read_only"] = "on"
	conn, err := pgx.ConnectConfig(ctx, c)
	fxF5Check(t, err == nil, "cannot authenticate pgA preflight")
	// Close promptly on the successful path and retain the registered hook
	// for every partial setup path. Repeated cleanup of this handle is safe.
	closeConn := custody.acquire("pg_preflight_connection", fmt.Sprint(conn.PgConn().PID()), func() error {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return conn.Close(closeCtx)
	})
	var e fxF5Engine
	var role string
	var readOnly bool
	var major int
	fxF5Must(t, conn.QueryRow(ctx, `SELECT current_database(),system_identifier::text,current_schema(),session_user::text,
  pg_postmaster_start_time(),session_user::regrole::oid,current_user::text,current_setting('transaction_read_only')='on',
  current_setting('server_version_num')::int / 10000 FROM pg_control_system()`).Scan(&e.Database, &e.System, &e.Schema, &e.Admin, &e.Started, &e.AdminOID, &role, &readOnly, &major))
	fxF5Check(t, readOnly && major == 16 && e.Database == dbs["pgA"].Database && e.System == dbs["pgA"].System && e.Admin == c.User &&
		e.Admin == role && e.AdminOID != 0 && e.Schema == "pg_catalog" && !e.Started.IsZero(), "pre-write connection is not the controller-owned pgA identity")
	fxF5Must(t, closeConn())
	fxF5Receipt(t, "read-only pgA and producer binding before writes", struct {
		Producer, Tree, Test string
		Engine               fxF5Engine
		Preflight            json.RawMessage
	}{producer, manifest.Tree, t.Name(), e, raw})
	return e, cfg
}

type fxF5Resource struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

type fxF5Custody struct {
	t           *testing.T
	id          string
	resources   []*fxF5Resource
	recoveryOID uint32
}

func fxF5NewCustody(t *testing.T) *fxF5Custody {
	t.Helper()
	c := &fxF5Custody{t: t, id: fxF5Suffix(t)}
	// Registered first, so the summary runs after all resource hooks.
	t.Cleanup(func() {
		clean := true
		for _, res := range c.resources {
			clean = clean && res.State == "released"
		}
		fxF5Receipt(t, "cleanup_contract", struct {
			Version, Attempt, Test, Scope string
			Complete                      bool
			CleanupProven                 bool     `json:"cleanup_proven"`
			TestFailed                    bool     `json:"test_failed"`
			ControllerObligations         []string `json:"controller_obligations"`
			Resources                     []*fxF5Resource
		}{"fx-f5-cleanup-v1", c.id, t.Name(), "Go process and exact attempt SQL identities", clean, false, t.Failed(), []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"}, c.resources})
		if !clean {
			t.Error("attempt-local cleanup not fully verified")
		}
	})
	return c
}

func (c *fxF5Custody) acquire(kind, id string, cleanup func() error) func() error {
	c.t.Helper()
	res := &fxF5Resource{Kind: kind, ID: id, State: "acquired"}
	var once sync.Once
	var result error
	release := func() error {
		once.Do(func() {
			result = cleanup()
			if result == nil {
				res.State = "released"
			} else {
				res.State = "failed"
				res.Error = result.Error()
			}
			fxF5Receipt(c.t, "cleanup_result", struct {
				Attempt  string
				Resource fxF5Resource
			}{c.id, *res})
		})
		return result
	}
	c.t.Cleanup(func() {
		if err := release(); err != nil {
			c.t.Errorf("%s %s cleanup: %v", kind, id, err)
		}
	})
	c.resources = append(c.resources, res)
	fxF5Receipt(c.t, "cleanup_acquired", struct {
		Attempt  string
		Resource fxF5Resource
	}{c.id, *res})
	return release
}

func fxF5ClosePool(pool *pgxpool.Pool) error {
	done := make(chan struct{})
	go func() { defer close(done); pool.Close() }()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errors.New("bounded pool close expired")
	}
}

func fxF5TrackPool(c *fxF5Custody, pool *pgxpool.Pool, label string) {
	cfg := pool.Config().ConnConfig
	c.acquire("pg_pool", label+":"+cfg.User+"/"+cfg.RuntimeParams["application_name"], func() error {
		return fxF5ClosePool(pool)
	})
}

func fxF5Rollback(tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := tx.Rollback(ctx)
	if errors.Is(err, pgx.ErrTxClosed) {
		return nil
	}
	return err
}

func fxF5RequireSQLDomain(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, preflight fxF5Engine) error {
	var database, system, owner, effective string
	err := db.QueryRow(ctx, `SELECT current_database(),system_identifier::text,session_user::text,current_user::text
  FROM pg_catalog.pg_control_system()`).Scan(&database, &system, &owner, &effective)
	if err != nil {
		return err
	}
	if database != preflight.Database || system != preflight.System || owner != preflight.Admin || effective != owner {
		return errors.New("SQL resource is not on the bound pgA system/database and admin identity")
	}
	return nil
}

// Role acquisition is transactional, so a failure before exact OID capture
// cannot commit an untracked role. Once captured, cleanup is armed before COMMIT.
func fxF5CreateRole(t *testing.T, ctx context.Context, custody *fxF5Custody, admin *pgxpool.Pool,
	e fxF5Engine, role, attributes string, dropOwned bool, setup func(pgx.Tx, string)) uint32 {
	t.Helper()
	ident := pgx.Identifier{role}.Sanitize()
	tx, err := admin.Begin(ctx)
	fxF5Must(t, err)
	rollback := custody.acquire("pg_setup_transaction", "create_role:"+role, func() error { return fxF5Rollback(tx) })
	defer func() { _ = rollback() }()
	fxF5Must(t, fxF5RequireSQLDomain(ctx, tx, e))
	_, err = tx.Exec(ctx, "CREATE ROLE "+ident+" "+attributes)
	fxF5Check(t, err == nil, "could not create fresh attempt-local SQL role: "+role)
	var oid uint32
	fxF5Must(t, tx.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&oid))
	custody.acquire("pg_role", fmt.Sprintf("%s/%s/%s/%d", e.System, e.Database, role, oid), func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, err := admin.Begin(ctx)
		if err != nil {
			return err
		}
		defer fxF5Rollback(tx)
		if err := fxF5RequireSQLDomain(ctx, tx, e); err != nil {
			return err
		}
		var actual uint32
		err = tx.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&actual)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if actual != oid || oid == 0 {
				return fmt.Errorf("refusing role cleanup with different OID %d", actual)
			}
			// PostgreSQL can still be removing a backend just after the Go
			// pool closes. Prove absence in a bounded window with fresh stats.
			sessions, cancelSessions := context.WithTimeout(ctx, time.Second)
			defer cancelSessions()
			for {
				if _, err = tx.Exec(sessions, "SELECT pg_catalog.pg_stat_clear_snapshot()"); err != nil {
					return err
				}
				var active bool
				if err = tx.QueryRow(sessions, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usesysid=$1)", oid).Scan(&active); err != nil {
					return err
				}
				if !active {
					break
				}
				select {
				case <-sessions.Done():
					return errors.New("owned role still has a live PostgreSQL backend")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if dropOwned {
				if _, err = tx.Exec(ctx, "DROP OWNED BY "+ident); err != nil {
					return err
				}
			}
			if _, err = tx.Exec(ctx, "DROP ROLE "+ident); err != nil {
				return err
			}
		}
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=$1 OR oid=$2)", role, oid).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("owned role name or OID still present")
		}
		return tx.Commit(ctx)
	})
	if setup != nil {
		setup(tx, ident)
	}
	fxF5Must(t, tx.Commit(ctx))
	return oid
}

func fxF5OwnedPool(t *testing.T, ctx context.Context, custody *fxF5Custody, admin *pgxpool.Pool, e fxF5Engine,
	role, password string, grants ...string) (*pgxpool.Pool, uint32) {
	t.Helper()
	oid := fxF5CreateRole(t, ctx, custody, admin, e, role, "LOGIN PASSWORD '"+password+"'", true, func(tx pgx.Tx, ident string) {
		_, err := tx.Exec(ctx, "GRANT USAGE ON SCHEMA "+pgx.Identifier{e.Schema}.Sanitize()+" TO "+ident)
		fxF5Must(t, err)
		for _, grant := range grants {
			sql := grant + " TO " + ident
			if grant == "GRANT charter_synthetic_recovery" {
				sql += " WITH SET FALSE"
			}
			_, err = tx.Exec(ctx, sql)
			fxF5Must(t, err)
		}
	})
	cfg := admin.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = role, password
	app := "charter_test_f5_" + role
	cfg.ConnConfig.RuntimeParams["application_name"] = app[:min(len(app), 63)]
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	fxF5Must(t, err)
	fxF5TrackPool(custody, pool, "owned login")
	fxF5Must(t, pool.Ping(ctx))
	return pool, oid
}

func fxF5Suffix(t *testing.T) string {
	t.Helper()
	var key [16]byte
	_, err := rand.Read(key[:])
	fxF5Must(t, err)
	return hex.EncodeToString(key[:])
}

// Mirrors newEnv seeding, but owns the bootstrap pool, exact schema OID,
// migration-created ACL roles and IdP explicitly, including partial setup.
func fxF5NewEnv(t *testing.T, ctx context.Context, custody *fxF5Custody, preflight fxF5Engine, cfg *pgxpool.Config) *env {
	t.Helper()
	base := cfg.Copy()
	base.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	base.ConnConfig.RuntimeParams["application_name"] = "charter_test_admin_" + custody.id
	bootstrap, err := pgxpool.NewWithConfig(ctx, base)
	fxF5Must(t, err)
	fxF5TrackPool(custody, bootstrap, "schema bootstrap")
	fxF5Must(t, fxF5RequireSQLDomain(ctx, bootstrap, preflight))
	fxF5Check(t, fxF5EngineInfo(t, ctx, bootstrap).Started.Equal(preflight.Started), "pgA restarted between read-only preflight and fixture setup")

	// Preprovision only absent groups used by the pinned migrations. This
	// keeps any cluster-role allocation attributable even if migration fails
	// halfway through. Pre-existing group identities are not teardown targets.
	for _, role := range []string{"charter_evidence_app", "charter_workspace_app", "charter_budget_app", "charter_synthetic_inspection", "charter_synthetic_recovery"} {
		var oid uint32
		var login bool
		err := bootstrap.QueryRow(ctx, "SELECT oid,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&oid, &login)
		if errors.Is(err, pgx.ErrNoRows) {
			created := fxF5CreateRole(t, ctx, custody, bootstrap, preflight, role, "NOLOGIN", false, nil)
			if role == "charter_synthetic_recovery" {
				custody.recoveryOID = created
			}
		} else {
			fxF5Must(t, err)
			fxF5Check(t, role != "charter_synthetic_recovery", "refusing pre-existing recovery group without attempt-owned OID")
			fxF5Check(t, oid != 0 && !login, "migration group is not an existing NOLOGIN identity")
			fxF5Receipt(t, "pre-existing migration role not owned by this attempt", struct {
				Name string
				OID  uint32
			}{role, oid})
		}
	}

	schema := "charter_test_" + custody.id
	ident := pgx.Identifier{schema}.Sanitize()
	tx, err := bootstrap.Begin(ctx)
	fxF5Must(t, err)
	rollback := custody.acquire("pg_setup_transaction", "create_schema:"+schema, func() error { return fxF5Rollback(tx) })
	defer func() { _ = rollback() }()
	fxF5Must(t, fxF5RequireSQLDomain(ctx, tx, preflight))
	_, err = tx.Exec(ctx, "CREATE SCHEMA "+ident)
	fxF5Must(t, err)
	var schemaOID uint32
	fxF5Must(t, tx.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_namespace WHERE nspname=$1", schema).Scan(&schemaOID))
	custody.acquire("pg_schema", fmt.Sprintf("%s/%s/%s/%d", preflight.System, preflight.Database, schema, schemaOID), func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, err := bootstrap.Begin(ctx)
		if err != nil {
			return err
		}
		defer fxF5Rollback(tx)
		if err := fxF5RequireSQLDomain(ctx, tx, preflight); err != nil {
			return err
		}
		var actual uint32
		var owner string
		err = tx.QueryRow(ctx, "SELECT oid,pg_catalog.pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace WHERE nspname=$1", schema).Scan(&actual, &owner)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if actual != schemaOID || schemaOID == 0 || owner != preflight.Admin {
				return errors.New("refusing cleanup of mismatched schema OID or owner")
			}
			if _, err = tx.Exec(ctx, "DROP SCHEMA "+ident+" CASCADE"); err != nil {
				return err
			}
		}
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname=$1 OR oid=$2)", schema, schemaOID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("owned schema name or OID still present")
		}
		return tx.Commit(ctx)
	})
	fxF5Must(t, tx.Commit(ctx))
	fxF5Must(t, rollback())
	sc := cfg.Copy()
	sc.ConnConfig.RuntimeParams["search_path"] = schema
	sc.ConnConfig.RuntimeParams["application_name"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, sc)
	fxF5Must(t, err)
	fxF5TrackPool(custody, pool, "schema admin")
	actual := fxF5EngineInfo(t, ctx, pool)
	fxF5Check(t, actual.System == preflight.System && actual.Database == preflight.Database && actual.Admin == preflight.Admin && actual.AdminOID == preflight.AdminOID &&
		actual.Started.Equal(preflight.Started) && actual.Schema == schema, "schema admin is not on the preflight-bound pgA and exact owned schema")
	_, err = migrate.Up(ctx, pool)
	fxF5Must(t, err)
	idp := syntheticidp.New(audience, idpTenant)
	custody.acquire("go_oidc_server", idp.Issuer, func() error {
		done := make(chan struct{})
		go func() { defer close(done); idp.Server.CloseClientConnections(); idp.Server.Close() }()
		timer := time.NewTimer(4 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
			return nil
		case <-timer.C:
			return errors.New("bounded synthetic IdP close expired")
		}
	})
	st := &store.Store{DB: pool}
	e := &env{t: t, idp: idp, st: st, users: map[string]string{}}
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	e.tenant = must(st.CreateTenant(ctx, idp.Issuer, idpTenant, "tenant-a"))
	e.otherTen = must(st.CreateTenant(ctx, idp.Issuer, "tenant-b", "tenant-b"))
	for _, n := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		e.users[n] = must(st.CreateUser(ctx, e.tenant, "sub-"+n, n))
	}
	e.users["zed"] = must(st.CreateUser(ctx, e.otherTen, "sub-zed", "zed (other tenant)"))
	e.p1 = must(st.CreateProject(ctx, e.tenant, "P1"))
	e.p2 = must(st.CreateProject(ctx, e.tenant, "P2"))
	e.a1 = must(st.CreateArtifact(ctx, e.tenant, e.p1, "P1 memo", "needle-one alpha"))
	e.a2 = must(st.CreateArtifact(ctx, e.tenant, e.p2, "P2 memo", "needle-two secret-beta"))
	for u, p := range map[string]string{"alice": e.p1, "bob": e.p2} {
		if err := st.SeedMember(ctx, e.tenant, p, e.users[u]); err != nil {
			t.Fatal(err)
		}
	}
	for u, r := range map[string]string{"carol": store.RoleTenantAdmin, "dave": store.RoleRecordsOfficer,
		"erin": store.RoleExportReviewer, "frank": store.RoleOperator} {
		if err := st.SeedRole(ctx, e.tenant, e.users[u], r); err != nil {
			t.Fatal(err)
		}
	}
	v, err := oidc.NewVerifier(oidc.Config{Issuer: idp.Issuer, Audience: audience, TenantID: idpTenant, RequiredScope: idp.Scope,
		Keys: &oidc.JWKSFetcher{URL: idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	e.auth = &Auth{Verifier: v, Store: st, Logf: func(string, ...any) {},
		Evidence: &evidence.Recorder{Backend: evidence.PG{DB: pool}, Policy: StubPolicy()}}
	return e
}

// Adapt SyntheticRuntime and newReadsHTTP's in-schema seed to one tenant's
// routes. This avoids any by-name-only role cleanup or foreign/ungated
// handlers in the measured construction. All routes use production composition.
func fxF5Fixture(t *testing.T, ctx context.Context, custody *fxF5Custody, e *env, engine fxF5Engine) (*membershipHTTP, map[string]uint32) {
	t.Helper()
	f := &membershipHTTP{e: e, ctx: ctx}
	schema := pgx.Identifier{engine.Schema}.Sanitize()
	f.exec(t, "REVOKE ALL ON ALL TABLES IN SCHEMA "+schema+" FROM charter_workspace_app, charter_evidence_app")
	f.exec(t, "REVOKE ALL ON ALL SEQUENCES IN SCHEMA "+schema+" FROM charter_workspace_app, charter_evidence_app")
	f.exec(t, `UPDATE instance SET deployment_mode='pp10-synthetic-membership';
	 GRANT SELECT ON instance, schema_migrations, tenants, users, tenant_roles, projects, holds, hold_custodians, matter_hold_epochs,
		retention_items, retention_policies, tenant_protection, hold_version_claims, disposal_plans TO charter_synthetic_inspection;
	 GRANT INSERT ON holds, hold_custodians, matter_hold_epochs, retention_items, tenant_protection, hold_version_claims, audit_log TO charter_synthetic_inspection;
	 GRANT UPDATE(name) ON tenants TO charter_synthetic_inspection;
	 GRANT UPDATE(state,effective_at,report) ON holds TO charter_synthetic_inspection;
	 GRANT UPDATE(epoch) ON matter_hold_epochs TO charter_synthetic_inspection;
	 GRANT UPDATE(state,observed_epoch,pending_since,tombstoned_at) ON retention_items TO charter_synthetic_inspection;
	 GRANT UPDATE(fenced_at) ON tenant_protection TO charter_synthetic_inspection;
	 GRANT UPDATE(state,verified_at) ON hold_version_claims TO charter_synthetic_inspection;
	 GRANT USAGE ON SEQUENCE audit_log_id_seq TO charter_synthetic_inspection;
	 GRANT SELECT ON synthetic_membership_policies, synthetic_membership_documents, synthetic_membership_requests, synthetic_membership_grants TO charter_synthetic_inspection;
	 GRANT INSERT ON synthetic_membership_requests, synthetic_membership_grants, synthetic_membership_audit TO charter_synthetic_inspection;
	 GRANT UPDATE(revoked_at) ON synthetic_membership_grants TO charter_synthetic_inspection;
	 GRANT USAGE ON SEQUENCE synthetic_membership_audit_id_seq TO charter_synthetic_inspection`)
	suffix := fxF5Suffix(t)
	var recOID, identityOID uint32
	f.records, recOID = fxF5OwnedPool(t, ctx, custody, e.st.DB, engine, "charter_syn_rec_"+suffix, "f5-records-"+fxF5Suffix(t),
		"GRANT charter_synthetic_inspection", "GRANT SELECT ON synthetic_read_policies,synthetic_read_requests,synthetic_read_grants,synthetic_read_audit_source",
		"GRANT INSERT ON synthetic_read_requests,synthetic_read_grants,synthetic_read_decisions",
		"GRANT UPDATE(revoked_at) ON synthetic_read_grants", "GRANT USAGE ON SEQUENCE synthetic_read_decisions_id_seq")
	f.identity, identityOID = fxF5OwnedPool(t, ctx, custody, e.st.DB, engine, "charter_syn_id_"+suffix, "f5-identity-"+fxF5Suffix(t),
		"GRANT SELECT ON tenants,users,identities,tenant_roles")
	fxF5Must(t, e.st.DB.QueryRow(ctx, "SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2", e.tenant, e.p1).Scan(&f.matter))
	f.exec(t, `INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
	 VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$4::uuid,$5::uuid,$6::uuid],ARRAY[$7::uuid],1800)`,
		e.tenant, e.p1, f.matter, e.users["carol"], e.users["alice"], e.users["erin"], e.users["bob"])
	f.exec(t, `INSERT INTO synthetic_membership_documents(tenant_id,project_id,matter_id,title,body)
	 VALUES($1,$2,$3,'fixture title','protected fixture body')`, e.tenant, e.p1, f.matter)
	f.exec(t, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`,
		e.tenant, f.matter, e.users["dave"])
	f.exec(t, `INSERT INTO synthetic_inspection_policy_revisions(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
	 VALUES($1,$2,$3,1,0,$4,ARRAY[$5::uuid],ARRAY[$6::uuid],1800,'records_desk')`,
		e.tenant, f.matter, e.p1, e.users["carol"], e.users["erin"], e.users["alice"])
	f.fixture = &inspectionStorageFixture{
		turn: evidence.TurnIdentity{TenantID: e.tenant, ProjectID: e.p1, MatterID: f.matter, CustodianID: e.users["alice"],
			TurnID: evidence.NewUUID(), RecordedAt: time.Now().Add(-time.Hour)},
		ref: evidence.VersionRef{Key: "membership-hold-fixture", Version: "v1"}, deadline: time.Now().Add(fxF5Lifetime * time.Second),
	}
	f.service = &records.Service{Store: &records.Store{DB: f.records}, Backend: f.fixture, Storage: f.fixture, Retained: true, Logf: func(string, ...any) {}}
	return f, map[string]uint32{f.records.Config().ConnConfig.User: recOID, f.identity.Config().ConnConfig.User: identityOID}
}

func fxF5Pool(t *testing.T, ctx context.Context, custody *fxF5Custody, source *pgxpool.Pool, app string, tr *fxF5Trace) *pgxpool.Pool {
	t.Helper()
	cfg := source.Config()
	// Runtime composition holds a catalog iterator while borrowing a second connection.
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 2, 0, 0
	cfg.MaxConnLifetime, cfg.MaxConnIdleTime = time.Hour, time.Hour
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	cfg.ConnConfig.Tracer = tr
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	fxF5Must(t, err)
	fxF5TrackPool(custody, p, "dedicated records")
	fxF5Must(t, p.Ping(ctx))
	return p
}

func fxF5Connection(t *testing.T, ctx context.Context, pool *pgxpool.Pool, engine fxF5Engine) fxF5Backend {
	t.Helper()
	var b fxF5Backend
	var effective, schema string
	fxF5Must(t, pool.QueryRow(ctx, `SELECT pg_backend_pid(),backend_start,current_database(),session_user::text,
		current_setting('application_name'),current_user::text,current_schema()
		FROM pg_stat_activity WHERE pid=pg_backend_pid()`).
		Scan(&b.PID, &b.Started, &b.Database, &b.Role, &b.App, &effective, &schema))
	cfg := pool.Config().ConnConfig
	fxF5Check(t, b.PID > 0 && b.Role == effective && b.Role == cfg.User && b.Database == engine.Database &&
		b.App == cfg.RuntimeParams["application_name"] && schema == engine.Schema, "pool live backend binding mismatch")
	return b
}

// The real stack retains capacity for its nested ACL reads. After each
// physical restart, each dedicated request pool instead starts the measured
// window with exactly one idle backend and no concurrent borrower. The
// waiter and complete request trace independently enforce that binding.
func fxF5BindMeasured(t *testing.T, ctx context.Context, pool *pgxpool.Pool, engine fxF5Engine) fxF5Backend {
	t.Helper()
	sole := func() bool {
		stat := pool.Stat()
		return stat.TotalConns() == 1 && stat.IdleConns() == 1 && stat.AcquiredConns() == 0 && stat.ConstructingConns() == 0
	}
	fxF5Check(t, sole(), "dedicated measured pool did not start with one available backend")
	b := fxF5Connection(t, ctx, pool, engine)
	fxF5Check(t, sole(), "dedicated backend was not returned alone to its measured pool")
	return b
}

type fxF5Scope struct {
	Engine        fxF5Engine
	Lineage       authority.Digest
	Roles         []fxF5Role
	Controls      []fxF5Role
	RecoveryGroup fxF5Role
	Pools         []fxF5PoolBinding
	Reachable     []string
	Paths         []fxF5RolePath
}

// Both handlers use the same records credential R and same authority Client.
// The real gated composition requires a *distinct* authenticated identity
// login. It is not an alternate records credential, but is reachable by
// both handlers, so the barrier covers it too. The only privileged pool is
// admin; guarded does recovery/control, and neither is wired to a handler.
type fxF5RolePath struct {
	Login, Effective                   string
	LoginOID, EffectiveOID             uint32
	Connect, Usage, Create, Privileged bool
	Set, Inherits, Member              bool
}

func fxF5Census(t *testing.T, ctx context.Context, f *membershipHTTP, a, b, guard *pgxpool.Pool, e fxF5Engine,
	lineage authority.Digest, owned map[string]uint32, recoveryOID uint32, login bool) fxF5Scope {
	t.Helper()
	scope := fxF5Scope{Engine: e, Lineage: lineage}
	names := []string{a.Config().ConnConfig.User, f.identity.Config().ConnConfig.User}
	fxF5Check(t, a != b && a.Config().ConnConfig.User == b.Config().ConnConfig.User &&
		strings.HasPrefix(names[0], "charter_syn_rec_") &&
		names[1] == "charter_syn_id_"+strings.TrimPrefix(names[0], "charter_syn_rec_") && names[0] != names[1],
		"records and identity pool do not match fresh fixture-owned logins")
	for i, name := range names {
		r, err := fxF5RoleInfo(ctx, f.e.st.DB, name)
		fxF5Must(t, err)
		fxF5Check(t, r.OID != 0 && r.OID == owned[name] && r.Login == login && r.Connect && r.Inherit && !r.Privileged && r.ConnLimit == -1 && r.ValidUntil == nil, "ordinary fixture login has wrong properties")
		members := fxF5Decode[[]fxF5Membership](t, r.Membership)
		if i == 0 {
			fxF5Check(t, len(members) == 1 && members[0].Member == name && members[0].Role == "charter_synthetic_inspection" &&
				members[0].RoleOID != 0 && !members[0].Login && !members[0].Admin && members[0].Inherit,
				"records login has an unexpected usable role path")
		} else {
			fxF5Check(t, len(members) == 0, "identity login has unexpected role grants or members")
		}
		scope.Roles = append(scope.Roles, r)
	}
	for _, arg := range []struct {
		use  string
		pool *pgxpool.Pool
	}{
		{"A records", a}, {"B records", b}, {"A and B identity", f.identity}, {"owner/audit and DDL control", f.e.st.DB}, {"guarded writer only", guard},
	} {
		p := fxF5Binding(arg.use, arg.pool)
		c := arg.pool.Config().ConnConfig
		fxF5Check(t, p.Host == a.Config().ConnConfig.Host && p.Port == a.Config().ConnConfig.Port &&
			p.Database == e.Database && p.Schema == e.Schema && len(c.Fallbacks) == 0 && c.RuntimeParams["role"] == "",
			"alternate pool endpoint/login/schema or SET ROLE path")
		scope.Pools = append(scope.Pools, p)
	}
	for _, name := range []string{e.Admin, guard.Config().ConnConfig.User} {
		r, err := fxF5RoleInfo(ctx, f.e.st.DB, name)
		fxF5Must(t, err)
		fxF5Check(t, r.OID != 0 && r.Login && r.Connect && !slices.Contains(names, name), "control pool appears in ordinary credentials")
		scope.Controls = append(scope.Controls, r)
	}
	adminRole, guardRole := scope.Controls[0], scope.Controls[1]
	admin := f.e.st.DB
	fxF5Check(t, admin != guard && admin != a && admin != b && admin != f.identity &&
		guard != a && guard != b && guard != f.identity &&
		admin.Config().ConnConfig.User == adminRole.Name && guard.Config().ConnConfig.User == guardRole.Name &&
		adminRole.OID != guardRole.OID && adminRole.OID == e.AdminOID && adminRole.Privileged &&
		!guardRole.Privileged && guardRole.OID == owned[guardRole.Name] && len(owned) == 3,
		"control credentials are not disjoint, exact or under fixture custody")
	for _, ordinary := range []*pgxpool.Pool{a, b, f.identity} {
		c := ordinary.Config().ConnConfig
		fxF5Check(t, c.Password != "" && c.Password != admin.Config().ConnConfig.Password && c.Password != guard.Config().ConnConfig.Password,
			"ordinary pool config exposes a control credential")
	}
	fxF5Check(t, len(fxF5Decode[[]fxF5Membership](t, adminRole.Membership)) == 0,
		"admin has explicit role delegation or an alternate member")
	group, err := fxF5RoleInfo(ctx, admin, "charter_synthetic_recovery")
	fxF5Must(t, err)
	scope.RecoveryGroup = group
	guardEdges := fxF5Decode[[]fxF5Membership](t, guardRole.Membership)
	groupEdges := fxF5Decode[[]fxF5Membership](t, group.Membership)
	fxF5Check(t, recoveryOID != 0 && group.OID == recoveryOID && !group.Login && !group.Privileged &&
		len(guardEdges) == 1 && reflect.DeepEqual(groupEdges, guardEdges) &&
		guardEdges[0].Member == guardRole.Name && guardEdges[0].Role == group.Name && guardEdges[0].RoleOID == group.OID &&
		guardEdges[0].Inherit && !guardEdges[0].Set && !guardEdges[0].Admin,
		"recovery group is not an owned, non-login, non-delegating role inherited only by the guarded writer")
	for _, pool := range []*pgxpool.Pool{admin, guard} {
		live := fxF5Connection(t, ctx, pool, e)
		fxF5Receipt(t, "live direct control authentication without role switch", live)
	}
	fxF5Must(t, fxF5RequireSQLDomain(ctx, admin, e))
	sessions := fxF5Sessions(t, ctx, admin, []string{adminRole.Name, guardRole.Name}, nil)
	fxF5Receipt(t, "control session census", sessions)
	for _, sess := range sessions {
		app := admin.Config().ConnConfig.RuntimeParams["application_name"]
		permitted := sess.Role == adminRole.Name && (sess.App == app || sess.App == "charter_test_admin_"+strings.TrimPrefix(e.Schema, "charter_test_")) ||
			sess.Role == guardRole.Name && sess.App == guard.Config().ConnConfig.RuntimeParams["application_name"]
		fxF5Check(t, permitted && sess.Database == e.Database && sess.State == "idle" && !sess.InTransaction,
			"control credential has an unbound or active session")
	}

	// Include both control origins, and both outward SET and inheritance
	// graphs, in the same catalog inventory as every ordinary credential.
	// Superuser admin necessarily has implicit SET to all roles. Its
	// exception is exclusive direct custody with zero explicit delegation,
	// not a claim that PostgreSQL takes that power away from the superuser.
	rows, err := admin.Query(ctx, `SELECT src.rolname,src.oid,dst.rolname,dst.oid,
   has_database_privilege(src.oid,current_database(),'CONNECT'),
   has_schema_privilege(dst.oid,$1,'USAGE'),has_schema_privilege(dst.oid,$1,'CREATE'),
   dst.rolsuper OR dst.rolcreatedb OR dst.rolcreaterole OR dst.rolreplication OR dst.rolbypassrls,
   pg_has_role(src.oid,dst.oid,'SET'),pg_has_role(src.oid,dst.oid,'USAGE'),pg_has_role(src.oid,dst.oid,'MEMBER')
  FROM pg_roles src CROSS JOIN pg_roles dst
  WHERE (src.rolcanlogin OR src.rolname=ANY($2::text[]))
  AND (src.oid=dst.oid OR pg_has_role(src.oid,dst.oid,'SET') OR pg_has_role(src.oid,dst.oid,'USAGE') OR pg_has_role(src.oid,dst.oid,'MEMBER'))
  ORDER BY src.rolname,dst.rolname`, e.Schema, append(slices.Clone(names), group.Name))
	fxF5Must(t, err)
	defer rows.Close()
	for rows.Next() {
		var p fxF5RolePath
		fxF5Must(t, rows.Scan(&p.Login, &p.LoginOID, &p.Effective, &p.EffectiveOID, &p.Connect,
			&p.Usage, &p.Create, &p.Privileged, &p.Set, &p.Inherits, &p.Member))
		scope.Paths = append(scope.Paths, p)
	}
	fxF5Must(t, rows.Err())
	fxF5Receipt(t, "full ordinary and control role graph with schema privileges", scope)
	adminSelf, guardSelf, groupSelf, guardGroup := false, false, false, false
	for _, p := range scope.Paths {
		self := p.LoginOID == p.EffectiveOID && p.Login == p.Effective
		switch p.LoginOID {
		case adminRole.OID:
			if self {
				adminSelf = p.Connect && p.Usage && p.Create && p.Privileged
			}
			continue
		case guardRole.OID:
			if self {
				guardSelf = p.Connect && p.Usage && !p.Create && !p.Privileged
				continue
			}
			fxF5Check(t, p.EffectiveOID == group.OID && !p.Set && p.Inherits && p.Member && !p.Usage && !p.Create && !p.Privileged,
				"guard has an unexpected effective role, SET ROLE, or privileged schema path")
			guardGroup = true
			continue
		case group.OID:
			fxF5Check(t, self && !p.Usage && !p.Create && !p.Privileged, "recovery group reaches another role or has unexpected schema access")
			groupSelf = true
			continue
		}
		fxF5Check(t, p.EffectiveOID != adminRole.OID && p.EffectiveOID != guardRole.OID && p.EffectiveOID != group.OID,
			"ordinary identity has a membership, SET ROLE or inherited path to control")
		if p.Connect && (self || p.Set || p.Inherits) && (p.Usage || p.Create || p.Privileged) && !slices.Contains(scope.Reachable, p.Login) {
			scope.Reachable = append(scope.Reachable, p.Login)
		}
		if !slices.Contains(names, p.Login) {
			continue
		}
		own := self && p.LoginOID == owned[p.Login] && p.Usage
		var permittedGroup bool
		if p.Login == scope.Roles[0].Name && p.LoginOID == scope.Roles[0].OID && p.Effective == "charter_synthetic_inspection" {
			edges := fxF5Decode[[]fxF5Membership](t, scope.Roles[0].Membership)
			permittedGroup = len(edges) == 1 && p.EffectiveOID == edges[0].RoleOID && p.Set && p.Inherits && !p.Usage
		}
		fxF5Check(t, (own || permittedGroup) && !p.Create && !p.Privileged,
			"owned ordinary credential exposes a foreign effective identity or elevated schema access")
	}
	fxF5Check(t, adminSelf && guardSelf && groupSelf && guardGroup,
		"missing live control login, guarded inheritance or schema privilege proof")
	slices.Sort(names)
	slices.Sort(scope.Reachable)
	fxF5Receipt(t, "full ordinary and control credential census", scope)
	fxF5Check(t, slices.Equal(scope.Reachable, names), "reachable ordinary LOGIN or effective role path is unowned or not covered")

	return scope
}

func fxF5CompareCensus(t *testing.T, before, now fxF5Scope, login bool) {
	t.Helper()
	before.Roles = slices.Clone(before.Roles)
	for i := range before.Roles {
		before.Roles[i].Login = login
	}
	fxF5Check(t, reflect.DeepEqual(before, now), "complete credential census changed since ownership qualification")
}

type fxF5Session struct {
	fxF5Backend
	State         string
	InTransaction bool
	Outcome       string
}

// fxF5Sessions censuses client-credential sessions only: backend_type
// 'client backend'. Replication and background workers (e.g. the
// replica-topology walsender running under the owner role, observed as a
// NULL-database NULL-state session on attempt 3 of Q-FX-APPROVE-ROLLBACK)
// are infrastructure, not credential sessions, and are excluded.
func fxF5Sessions(t *testing.T, ctx context.Context, db *pgxpool.Pool, roleNames, apps []string) []fxF5Session {
	t.Helper()
	rows, err := db.Query(ctx, `SELECT pid,backend_start,coalesce(datname,''),usename,application_name,
		coalesce(state,''),xact_start IS NOT NULL FROM pg_stat_activity
		WHERE pid<>pg_backend_pid() AND backend_type='client backend' AND (usename=ANY($1::text[]) OR application_name=ANY($2::text[])) ORDER BY pid`, roleNames, apps)
	fxF5Must(t, err)
	defer rows.Close()
	out := []fxF5Session{}
	for rows.Next() {
		var s fxF5Session
		fxF5Must(t, rows.Scan(&s.PID, &s.Started, &s.Database, &s.Role, &s.App, &s.State, &s.InTransaction))
		out = append(out, s)
	}
	fxF5Must(t, rows.Err())
	return out
}

type fxF5Prepared struct {
	GID, Owner string
	Prepared   time.Time
}

func fxF5PreparedState(t *testing.T, ctx context.Context, db *pgxpool.Pool) []fxF5Prepared {
	t.Helper()
	rows, err := db.Query(ctx, `SELECT gid,owner,prepared FROM pg_prepared_xacts WHERE database=current_database() ORDER BY gid`)
	fxF5Must(t, err)
	defer rows.Close()
	out := []fxF5Prepared{}
	for rows.Next() {
		var p fxF5Prepared
		fxF5Must(t, rows.Scan(&p.GID, &p.Owner, &p.Prepared))
		out = append(out, p)
	}
	fxF5Must(t, rows.Err())
	return out
}

func fxF5Quiescent(t *testing.T, ctx context.Context, db *pgxpool.Pool, scope fxF5Scope, label string, expected ...fxF5Backend) {
	t.Helper()
	apps := []string{"charter_test_admin_" + strings.TrimPrefix(scope.Engine.Schema, "charter_test_")}
	for _, p := range scope.Pools {
		apps = append(apps, p.Application)
	}
	sessions := fxF5Sessions(t, ctx, db, []string{scope.Roles[0].Name, scope.Roles[1].Name, scope.Controls[1].Name}, apps)
	prepared := fxF5PreparedState(t, ctx, db)
	fxF5Receipt(t, label, struct {
		Sessions []fxF5Session
		Prepared []fxF5Prepared
	}{sessions, prepared})
	fxF5Check(t, len(prepared) == 0, "unaccounted prepared transaction in database")
	for _, s := range sessions {
		fxF5Check(t, s.State == "idle" && !s.InTransaction, "fixture backend is not transaction-free")
	}
	for _, b := range expected {
		n := 0
		for _, s := range sessions {
			if s.PID == b.PID && s.Started.Equal(b.Started) && s.Database == b.Database && s.Role == b.Role && s.App == b.App {
				n++
			}
		}
		fxF5Check(t, n == 1, "named finished request backend not observed idle")
	}
}

type fxF5Markers struct {
	Position, Acked uint64
	Digest, Root    []byte
}

func fxF5Image(t *testing.T, ctx context.Context, db *pgxpool.Pool, tenant string) fxF5Markers {
	t.Helper()
	var m fxF5Markers
	fxF5Must(t, db.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root
		FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&m.Position, &m.Acked, &m.Digest, &m.Root))
	return m
}

func fxF5Agrees(m fxF5Markers, h authority.HeadInfo) bool {
	return m.Position == m.Acked && m.Acked == h.AuthorityHead && bytes.Equal(m.Digest, h.AuthorityHeadDigest[:]) &&
		bytes.Equal(m.Root, h.CompletionRoot[:])
}

func fxF5Restart(t *testing.T, ctx context.Context, r *drillRig, marker string, prior fxF5Engine, admin *pgxpool.Pool, pools ...*pgxpool.Pool) fxF5Engine {
	t.Helper()
	_, err := os.Stat(drillMark(r, marker, "request"))
	fxF5Check(t, os.IsNotExist(err), "previous marker request was not consumed")
	drillSignal(t, r, marker, "")
	drillWait(t, r, marker)
	_, err = os.Stat(drillMark(r, marker, "request"))
	fxF5Check(t, os.IsNotExist(err), "driver completion did not consume marker request")
	admin.Reset()
	for _, p := range pools {
		p.Reset()
	}
	fxF5Must(t, admin.Ping(ctx))
	for _, p := range pools {
		fxF5Must(t, p.Ping(ctx))
	}
	actual := fxF5EngineInfo(t, ctx, admin)
	fxF5Check(t, actual.Database == prior.Database && actual.System == prior.System && actual.Schema == prior.Schema &&
		actual.Admin == prior.Admin && actual.AdminOID == prior.AdminOID && actual.Started.After(prior.Started), "no fresh postmaster on the exact owned physical pgA domain")
	fxF5Receipt(t, marker, actual)
	return actual
}

type fxF5DrainRole struct {
	Role                                 fxF5Role
	Backends                             []fxF5Session
	RemainingBackends, PreparedRemaining int
	ReconnectSQLState                    string
}

type fxF5Drain struct {
	Owner                                authority.ControlSlot
	Scope                                fxF5Scope
	Roles                                []fxF5DrainRole
	RemainingBackends, PreparedRemaining int
}

func fxF5RoleNames(s fxF5Scope) []string {
	return []string{s.Roles[0].Name, s.Roles[1].Name}
}

func fxF5Disabled(t *testing.T, ctx context.Context, db *pgxpool.Pool, scope fxF5Scope) {
	t.Helper()
	for _, want := range scope.Roles {
		got, err := fxF5RoleInfo(ctx, db, want.Name)
		fxF5Must(t, err)
		want.Login = false
		fxF5Check(t, reflect.DeepEqual(got, want), "drained role login, OID or custody changed")
	}
	fxF5Check(t, len(fxF5Sessions(t, ctx, db, fxF5RoleNames(scope), nil)) == 0 &&
		len(fxF5PreparedState(t, ctx, db)) == 0, "database still has a serving backend or prepared xact")
}

func fxF5DrainServing(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, scope fxF5Scope, owner authority.ControlSlot, a, b fxF5Backend, recensus func(bool) fxF5Scope, configs ...*pgxpool.Pool) fxF5Drain {
	t.Helper()
	db := fx.audit
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	fxF5Must(t, err)
	fxF5Check(t, h.RecoveryActive && h.ControlSlot == owner, "admission lost before serving drain")
	// No work is launched after this entry until guarded completion and
	// readmission. Disable both owned paths atomically before enumerating
	// sessions, so the inventory cannot race a newly authenticated client.
	fxF5CompareCensus(t, scope, recensus(true), true)
	tx, err := db.Begin(ctx)
	fxF5Must(t, err)
	defer func() {
		if err := fxF5Rollback(tx); err != nil {
			t.Errorf("bounded rollback of the drain NOLOGIN transaction failed: %v", err)
		}
	}()
	for _, role := range scope.Roles {
		_, err = tx.Exec(ctx, "ALTER ROLE "+pgx.Identifier{role.Name}.Sanitize()+" NOLOGIN")
		fxF5Must(t, err)
	}
	fxF5Must(t, tx.Commit(ctx))
	receipt := fxF5Drain{Owner: owner, Scope: scope}
	sessions := fxF5Sessions(t, ctx, db, fxF5RoleNames(scope), nil)
	prepared := fxF5PreparedState(t, ctx, db)
	fxF5Receipt(t, "disabled login exact session/prepared inventory", struct {
		Sessions []fxF5Session
		Prepared []fxF5Prepared
	}{sessions, prepared})
	fxF5Check(t, len(prepared) == 0, "prepared work is not accounted for, leaving serving disabled")
	hasBackend := func(want fxF5Backend) bool {
		for _, s := range sessions {
			if reflect.DeepEqual(s.fxF5Backend, want) {
				return true
			}
		}
		return false
	}
	fxF5Check(t, hasBackend(a) && hasBackend(b), "both dedicated pool backends must be in the drain inventory")
	for _, role := range scope.Roles {
		rr := fxF5DrainRole{Role: role, Backends: []fxF5Session{}}
		for _, s := range sessions {
			if s.Role != role.Name {
				continue
			}
			fxF5Check(t, s.Database == scope.Engine.Database && !s.InTransaction && s.State == "idle", "unowned database session or unproven transaction end")
			var killed bool
			fxF5Must(t, db.QueryRow(ctx, `SELECT pg_terminate_backend(pid,3000) FROM pg_stat_activity
				WHERE pid=$1 AND backend_start=$2 AND datname=$3 AND usename=$4 AND application_name=$5
				AND usesysid=$6 AND backend_type='client backend' AND pid<>pg_backend_pid()`,
				s.PID, s.Started, s.Database, s.Role, s.App, role.OID).Scan(&killed))
			fxF5Check(t, killed, "exact backend termination did not complete")
			s.Outcome = "observed transaction-free before requested termination; PostgreSQL confirmed termination"
			rr.Backends = append(rr.Backends, s)
		}
		fxF5Check(t, len(rr.Backends) > 0, "no session observed for an in-use fixture credential")
		rr.RemainingBackends = len(fxF5Sessions(t, ctx, db, []string{role.Name}, nil))
		rr.PreparedRemaining = len(fxF5PreparedState(t, ctx, db))
		fxF5Check(t, rr.RemainingBackends == 0 && rr.PreparedRemaining == 0, "backend or prepared xact survived drain")
		roleNow, err := fxF5RoleInfo(ctx, db, role.Name)
		fxF5Must(t, err)
		fxF5Check(t, roleNow.OID == role.OID && !roleNow.Login, "NOLOGIN readback mismatch")
		attempts := 0
		for _, p := range configs {
			cfg := p.Config().ConnConfig
			if cfg.User != role.Name {
				continue
			}
			attempts++
			cfg.ConnectTimeout = 2 * time.Second
			conn, err := pgx.ConnectConfig(ctx, cfg)
			var unexpectedClose string
			if conn != nil {
				closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				if closeErr := conn.Close(closeCtx); closeErr != nil {
					unexpectedClose = closeErr.Error()
				}
				cancel()
			}
			var auth *pgconn.PgError
			fxF5Check(t, errors.As(err, &auth) && auth.Code == "28000", "fresh serving authentication did not receive SQLSTATE 28000")
			fxF5Check(t, unexpectedClose == "", "refused NOLOGIN connection did not close cleanly: "+unexpectedClose)
			if auth != nil {
				rr.ReconnectSQLState = auth.Code
			}
			fxF5Receipt(t, "real NOLOGIN reconnect refusal", struct {
				Binding         fxF5PoolBinding
				SQLState        string
				UnexpectedClose string
			}{
				fxF5Binding("denied reconnect", p), rr.ReconnectSQLState, unexpectedClose,
			})
		}
		fxF5Check(t, attempts > 0, "no tested reconnect path for owned role")
		receipt.Roles = append(receipt.Roles, rr)
	}
	receipt.RemainingBackends = len(fxF5Sessions(t, ctx, db, fxF5RoleNames(scope), nil))
	receipt.PreparedRemaining = len(fxF5PreparedState(t, ctx, db))
	fxF5Disabled(t, ctx, db, scope)
	fxF5Check(t, receipt.RemainingBackends == 0 && receipt.PreparedRemaining == 0, "positive drain receipt is not empty")
	fxF5Receipt(t, "verified positive drain", receipt)
	return receipt
}

func fxF5Readmit(t *testing.T, ctx context.Context, db *pgxpool.Pool, drain fxF5Drain, recensus func(bool) fxF5Scope, pools ...*pgxpool.Pool) {
	t.Helper()
	scope := drain.Scope
	fxF5Disabled(t, ctx, db, scope)
	fxF5Check(t, len(drain.Roles) == len(scope.Roles), "readmission role population mismatch")
	fxF5CompareCensus(t, scope, recensus(false), false)
	tx, err := db.Begin(ctx)
	fxF5Must(t, err)
	defer func() {
		if err := fxF5Rollback(tx); err != nil {
			t.Errorf("bounded rollback of the readmission LOGIN transaction failed: %v", err)
		}
	}()
	for i, want := range scope.Roles {
		fxF5Check(t, reflect.DeepEqual(want, drain.Roles[i].Role), "readmission OID/custody not bound to barrier")
		_, err := tx.Exec(ctx, "ALTER ROLE "+pgx.Identifier{want.Name}.Sanitize()+" LOGIN")
		fxF5Must(t, err)
	}
	fxF5Must(t, tx.Commit(ctx))
	for _, p := range pools {
		p.Reset()
	}
	for _, p := range pools {
		fxF5Must(t, p.Ping(ctx))
		got := fxF5Connection(t, ctx, p, scope.Engine)
		for _, rr := range drain.Roles {
			for _, old := range rr.Backends {
				fxF5Check(t, got.PID != old.PID || !got.Started.Equal(old.Started), "readmission reused a terminated session")
			}
		}
		fxF5Receipt(t, "readmitted fresh session", got)
	}
	for _, want := range scope.Roles {
		got, err := fxF5RoleInfo(ctx, db, want.Name)
		fxF5Must(t, err)
		fxF5Check(t, reflect.DeepEqual(got, want), "owned role did not read back its exact authorized login properties")
	}
}

func fxF5Stack(t *testing.T, f *membershipHTTP, db *pgxpool.Pool, serving *authority.Client) *membershipHTTP {
	t.Helper()
	h, svc, store := *f, *f.service, *f.service.Store
	store.DB = db
	svc.Store = &store
	h.records, h.service = db, &svc
	g := records.NewAuthorityGate(serving)
	drillStartup(t, g, h.ctx)
	h.h, _ = drillGatedStack(t, h.ctx, &h, g)
	h.foreign = nil // No alternate tenant route/handler is reachable from A or B.
	return &h
}

func fxF5RequestInspection(t *testing.T, f *membershipHTTP, hold, purpose string) records.SyntheticRequestResult {
	t.Helper()
	body := fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":%q}`,
		f.e.p1, f.matter, f.fixture.turn.TurnID, hold, f.e.users["alice"], purpose)
	h := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", body, 201))
	fxF5Check(t, h.ID != "" && len(h.Digest) == 64 && h.Escalation == "", "inspection approval target is not a real pending request")
	return h
}

func fxF5ApprovePath(h records.SyntheticRequestResult) (string, string) {
	return "/v1/synthetic/inspection/requests/" + h.ID + "/approve", fmt.Sprintf(`{"selection_digest":%q}`, h.Digest)
}

type fxF5Projection struct {
	Project, Matter, Hold string
	AuditID               int64
	Action, Outcome       string
	At                    time.Time
}

func fxF5SeedProjection(t *testing.T, ctx context.Context, f *membershipHTTP, surface string) fxF5Projection {
	t.Helper()
	if surface != "L" && surface != "A" {
		return fxF5Projection{}
	}
	e := f.e
	seed := fxF5Projection{Project: e.p2}
	fxF5Must(t, e.st.DB.QueryRow(ctx, "SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2", e.tenant, seed.Project).Scan(&seed.Matter))
	fxF5Check(t, seed.Matter != "" && seed.Matter != f.matter, "L/A projection seed must be in a distinct matter")
	f.exec(t, `INSERT INTO synthetic_read_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
 VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$4::uuid,$5::uuid,$6::uuid],ARRAY[$7::uuid],1800)`,
		e.tenant, seed.Project, seed.Matter, e.users["dave"], e.users["alice"], e.users["erin"], e.users["bob"])
	if surface == "L" {
		seed.Hold = evidence.NewUUID()
		f.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key)
   VALUES($1,$2,$3,'F5 independent lifecycle projection seed','pending',1,$4,'f5-lifecycle-source')`,
			seed.Hold, e.tenant, seed.Matter, e.users["dave"])
	} else {
		seed.Action, seed.Outcome, seed.At = "policy_edit", "allow", time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC)
		fxF5Must(t, e.st.DB.QueryRow(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,created_at)
   VALUES($1,$2,$3,$4,$5,$6) RETURNING audit_id`,
			e.tenant, seed.Matter, e.users["carol"], seed.Action, seed.Outcome, seed.At).Scan(&seed.AuditID))
		fxF5Check(t, seed.AuditID > 0, "did not insert exact independently specified audit seed")
	}
	fxF5Receipt(t, "independent positive projection input", struct {
		Tenant, Surface string
		Seed            fxF5Projection
	}{e.tenant, surface, seed})
	return seed
}

func fxF5SeedGrant(t *testing.T, f *membershipHTTP, surface, hold, purpose string, seed fxF5Projection) pp10Surface {
	t.Helper()
	switch surface {
	case "M":
		r := decodeMembership[records.SyntheticMembershipRequest](t, f.call(t, "carol", "POST", membershipBase+"requests",
			fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"subject_id":%q,"operation":"read","purpose":%q,"lifetime_seconds":%d}`,
				f.e.p1, f.matter, f.e.users["alice"], purpose, fxF5Lifetime), 201))
		g := f.grant(t, r)
		return pp10Surface{"M", membershipReadPath(f.e.p1, g.ID), g.ID, "synthetic_membership_audit", "use", "id"}
	case "I":
		path, body := fxF5ApprovePath(fxF5RequestInspection(t, f, hold, purpose))
		g := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", path, body, 201))
		return pp10Surface{"I", "/v1/synthetic/inspection/grants/" + g.ID + "/events", g.ID, "synthetic_inspection_audit", "use", "audit_id"}
	case "L", "A":
		projection := map[string]string{"L": "lifecycle", "A": "audit"}[surface]
		req := decodeMembership[records.SyntheticReadRequest](t, f.call(t, "dave", "POST", protectedReadsBase+"requests",
			fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"reader_id":%q,"projection":%q,"purpose":%q,"lifetime_seconds":%d}`,
				seed.Project, seed.Matter, f.e.users["alice"], projection, purpose, fxF5Lifetime), 201))
		g := readApprove(t, f, "erin", req)
		return pp10Surface{surface, readPagePath(g, projection, seed.Project, seed.Matter, ""), g.ID, "synthetic_read_decisions", "read", "id"}
	default:
		t.Fatalf("invalid surface %s", surface)
		return pp10Surface{}
	}
}

func fxF5Target(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, h records.SyntheticRequestResult) (string, string) {
	t.Helper()
	f := fx.http
	var row, before string
	var pending bool
	fxF5Must(t, fx.audit.QueryRow(ctx, `SELECT to_jsonb(r)::text,
		jsonb_build_object('grant_id',grant_id::text,'approver_id',approver_id::text,
			'revoked_at',extract(epoch from revoked_at),'expires_at',extract(epoch from expires_at),'approval_revision',approval_revision)::text,
		grant_id IS NULL AND revoked_at IS NULL AND encode(selection_digest,'hex')=$3 AND sponsor_id=$4 AND reviewer_id=$5
		AND project_id=$6 AND matter_id=$7 AND turn_id=$8 FROM synthetic_inspection_requests r WHERE tenant_id=$1 AND id=$2`,
		f.e.tenant, h.ID, h.Digest, f.e.users["dave"], f.e.users["alice"], f.e.p1, f.matter, f.fixture.turn.TurnID).Scan(&row, &before, &pending))
	fxF5Check(t, pending, "H is no longer the exact separate pending approve request")
	var compact bytes.Buffer
	fxF5Must(t, json.Compact(&compact, []byte(before)))
	return row, compact.String()
}

func fxF5Expected(t *testing.T, s pp10Surface, seed fxF5Projection) string {
	t.Helper()
	switch s.ID {
	case "M":
		return "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n"
	case "I":
		return inspectionEventBytes
	case "L":
		fxF5Check(t, seed.Hold != "", "missing independent lifecycle seed")
		return fmt.Sprintf("{\"rows\":[{\"hold_id\":%q,\"state\":\"pending\"}],\"count\":1}\n", seed.Hold)
	case "A":
		fxF5Check(t, seed.AuditID > 0 && seed.Action != "" && seed.Outcome != "" && !seed.At.IsZero(), "missing independent audit seed")
		return fmt.Sprintf("{\"rows\":[{\"action\":%q,\"outcome\":%q,\"at\":%q}],\"count\":1}\n",
			seed.Action, seed.Outcome, seed.At.Format(time.RFC3339Nano))
	}
	t.Fatalf("unknown expected surface %q", s.ID)
	return ""
}

type fxF5AuditRow struct {
	ID                      int64
	Tenant, Action, Outcome string
	Digest                  []byte
	At                      time.Time
	Xmin                    string
}
type fxF5AllowedRow struct {
	ID                           int64
	Tenant, Actor, Grant, Action string
	Position                     *uint64
	Digest                       []byte
}
type fxF5Audit struct {
	Rows         []fxF5AuditRow
	Scoped       []fxF5AllowedRow
	TenantAllows int
}

func fxF5ObserveAudit(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, s pp10Surface) fxF5Audit {
	t.Helper()
	f := fx.http
	tx, err := fx.audit.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	fxF5Must(t, err)
	defer func() {
		if err := fxF5Rollback(tx); err != nil {
			t.Errorf("bounded rollback of the read-only audit observation failed: %v", err)
		}
	}()
	var o fxF5Audit
	rows, err := tx.Query(ctx, `SELECT id,tenant_id::text,action,outcome,detail_digest,created_at,xmin::text
		FROM synthetic_recovery_audit WHERE tenant_id=$1 ORDER BY id`, f.e.tenant)
	fxF5Must(t, err)
	defer rows.Close()
	for rows.Next() {
		var r fxF5AuditRow
		fxF5Must(t, rows.Scan(&r.ID, &r.Tenant, &r.Action, &r.Outcome, &r.Digest, &r.At, &r.Xmin))
		o.Rows = append(o.Rows, r)
	}
	fxF5Must(t, rows.Err())
	rows.Close()
	rows, err = tx.Query(ctx, "SELECT "+s.Order+",tenant_id::text,actor_id::text,grant_id::text,action,authority_position,authority_digest FROM "+s.AuditTable+
		" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY "+s.Order,
		f.e.tenant, f.e.users["alice"], s.Grant, s.Action)
	fxF5Must(t, err)
	defer rows.Close()
	for rows.Next() {
		var row fxF5AllowedRow
		fxF5Must(t, rows.Scan(&row.ID, &row.Tenant, &row.Actor, &row.Grant, &row.Action, &row.Position, &row.Digest))
		o.Scoped = append(o.Scoped, row)
	}
	fxF5Must(t, rows.Err())
	rows.Close()
	for _, table := range []string{"synthetic_inspection_audit", "synthetic_membership_audit", "synthetic_read_decisions", "synthetic_recovery_audit"} {
		var n int
		fxF5Must(t, tx.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND outcome='allow'", f.e.tenant).Scan(&n))
		o.TenantAllows += n
	}
	fxF5Must(t, tx.Commit(ctx))
	return o
}

func fxF5NoAllow(before, after fxF5Audit) bool {
	return reflect.DeepEqual(before.Scoped, after.Scoped) && after.TenantAllows == before.TenantAllows
}

func fxF5Unknown(before, after fxF5Audit, tenant string, want []byte) (fxF5AuditRow, bool) {
	old := make(map[int64]fxF5AuditRow, len(before.Rows))
	for _, r := range before.Rows {
		if _, duplicate := old[r.ID]; duplicate {
			return fxF5AuditRow{}, false
		}
		old[r.ID] = r
	}
	seen := map[int64]bool{}
	var found fxF5AuditRow
	count := 0
	for _, r := range after.Rows {
		if seen[r.ID] {
			return found, false
		}
		seen[r.ID] = true
		if prior, ok := old[r.ID]; ok {
			if !reflect.DeepEqual(prior, r) {
				return found, false
			}
			delete(old, r.ID)
			continue
		}
		found = r
		count++
	}
	return found, len(old) == 0 && count == 1 && found.ID > 0 && found.Xmin != "" && !found.At.IsZero() && found.Tenant == tenant &&
		found.Action == "refusal" && found.Outcome == "unknown" && bytes.Equal(found.Digest, want)
}

func fxF5Refusal(t *testing.T, fx *pp10ContinuityFixture, before, after fxF5Audit, h authority.HeadInfo, state records.GateState,
	resp *httptest.ResponseRecorder, label string) fxF5AuditRow {
	t.Helper()
	fxF5BodyControl(t, label, resp, http.StatusServiceUnavailable, fxF5Unavailable)
	tenant := fx.http.e.tenant
	detail := q06q11UnknownDetailDigest(state, h)
	added, ok := fxF5Unknown(before, after, tenant, detail)
	fxF5Receipt(t, label+" row-id census", struct {
		Before, After fxF5Audit
		New           fxF5AuditRow
		State         records.GateState
	}{before, after, added, state})
	fxF5Check(t, ok && fxF5NoAllow(before, after), "expected one bound authority_unproven unknown and zero scoped/tenant-wide allows")
	for _, mode := range []string{"missing", "foreign tenant", "wrong digest"} {
		x := after
		x.Rows = slices.Clone(after.Rows)
		for i, r := range x.Rows {
			if r.ID != added.ID {
				continue
			}
			switch mode {
			case "missing":
				x.Rows = slices.Delete(x.Rows, i, i+1)
			case "foreign tenant":
				x.Rows[i].Tenant = fx.http.e.otherTen
			case "wrong digest":
				x.Rows[i].Digest = make([]byte, sha256.Size)
			}
			break
		}
		_, ok = fxF5Unknown(before, x, tenant, detail)
		fxF5Check(t, !ok, "unknown-audit comparator accepted "+mode)
		fxF5Receipt(t, label+" rejected copied "+mode, x)
	}
	return added
}

func fxF5AddedAllow(before, after []fxF5AllowedRow) (fxF5AllowedRow, bool) {
	old := make(map[int64]fxF5AllowedRow, len(before))
	for _, row := range before {
		if _, duplicate := old[row.ID]; duplicate {
			return fxF5AllowedRow{}, false
		}
		old[row.ID] = row
	}
	var added fxF5AllowedRow
	seen := make(map[int64]bool, len(after))
	for _, row := range after {
		if row.ID <= 0 || seen[row.ID] {
			return added, false
		}
		seen[row.ID] = true
		if prior, ok := old[row.ID]; ok {
			if !reflect.DeepEqual(prior, row) {
				return added, false
			}
			delete(old, row.ID)
		} else {
			if added.ID != 0 {
				return added, false
			}
			added = row
		}
	}
	return added, len(old) == 0 && added.ID > 0
}

func fxF5Allow(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, f *membershipHTTP, s pp10Surface,
	h authority.HeadInfo, seed fxF5Projection, label string) {
	t.Helper()
	before := fxF5ObserveAudit(t, ctx, fx, s)
	want := fxF5Expected(t, s, seed)
	r := f.send(ctx, "alice", "GET", s.Path, "")
	fxF5BodyControl(t, label, r, http.StatusOK, want)
	after := fxF5ObserveAudit(t, ctx, fx, s)
	added, ok := fxF5AddedAllow(before.Scoped, after.Scoped)
	fxF5Receipt(t, label+" exact +1 allow row and authority tuple", struct {
		Surface       pp10Surface
		Before, After fxF5Audit
		New           fxF5AllowedRow
		Head          authority.HeadInfo
	}{s, before, after, added, h})
	fxF5Check(t, ok && after.TenantAllows == before.TenantAllows+1 &&
		reflect.DeepEqual(before.Rows, after.Rows) && !fxF5NoAllow(before, after),
		"same observer did not prove one new scoped allow row and reject the zero predicate")
	fxF5Check(t, added.Tenant == f.e.tenant && added.Actor == f.e.users["alice"] && added.Grant == s.Grant && added.Action == s.Action &&
		added.Position != nil && *added.Position == h.AuthorityHead && bytes.Equal(added.Digest, h.AuthorityHeadDigest[:]),
		"sole new allow row does not bind the exact governing head and request scope")
}

func fxF5GateMatches(got, want records.GateState) bool { return got == want }

func fxF5Gate(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, want records.GateState, label string) records.GateState {
	t.Helper()
	got := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, fx.http.e.tenant)
	fxF5Receipt(t, label+" guarded direct gate", got)
	fxF5Check(t, fxF5GateMatches(got, want), "wrong directly observed guarded gate state")
	return got
}

// Structural check separate from cryptographic verification, so copied
// negative controls can isolate wrong H/I_H and an early terminal.
func fxF5Outstanding(s fxF5Chain, signed authority.Record, tenant, target, actor, intent string, before []byte) bool {
	if !slices.Equal(s.Head.UnresolvedIntents, []string{intent}) || intent == "" || intent == target {
		return false
	}
	matches := 0
	for _, r := range s.Records {
		switch r.Kind {
		case authority.KindIntent:
			var p authority.IntentPayload
			if json.Unmarshal(r.Payload, &p) != nil {
				return false
			}
			if p.IntentID != intent {
				continue
			}
			tr := p.Transition
			if r.TenantID != tenant || r.Slot != signed.Slot || r.Position != 0 || r.PrevDigest != signed.PrevDigest ||
				r.Digest != signed.Digest || r.Digest == authority.ZeroDigest || tr.IntentID != intent || tr.GrantID != target ||
				tr.GrantTable != fxF5TargetTable || tr.Kind != "approve" || tr.ActorID != actor || tr.RequestedBy != actor ||
				tr.SubKind != "" || tr.ProjectID != "" || tr.MatterID != "" || !bytes.Equal(tr.Applied, before) {
				return false
			}
			matches++
		case authority.KindApprove, authority.KindRevoke, authority.KindEpochAdvance:
			var p authority.TransitionPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == intent ||
				(r.Slot >= signed.Slot && p.GrantTable == fxF5TargetTable && p.GrantID == target) {
				return false
			}
		case authority.KindCancel:
			var p authority.CancelPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == intent {
				return false
			}
		case authority.KindReplayProgress:
			var p authority.ReplayProgressPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == intent {
				return false
			}
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == intent {
				return false
			}
		case authority.KindLineageGrant:
			var p authority.LineageGrantPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == intent {
				return false
			}
		}
	}
	return matches == 1
}

func fxF5RequireOutstanding(t *testing.T, s fxF5Chain, signed authority.Record, tenant, target, actor, intent string, before []byte) {
	t.Helper()
	fxF5Check(t, fxF5Outstanding(s, signed, tenant, target, actor, intent, before), "exact signed approve intent is absent, changed or already resolved")
	i := int(signed.Slot - 1)
	bad := s
	bad.Records = slices.Clone(s.Records)
	badIntent := fxF5Decode[authority.IntentPayload](t, bad.Records[i].Payload)
	badIntent.Transition.GrantID = intent
	bad.Records[i].Payload = fxF5JSON(t, badIntent)
	fxF5Check(t, !fxF5Outstanding(bad, signed, tenant, target, actor, intent, before), "structural predicate accepted copied mismatched target")
	fxF5Receipt(t, "rejected copied target", bad.Records[i])
	bad = s
	bad.Records = slices.Clone(s.Records)
	early := authority.Record{Kind: authority.KindCancel, TenantID: tenant, Slot: s.Head.SlotHead + 1, PrevDigest: s.last().Digest,
		Payload: fxF5JSON(t, authority.CancelPayload{IntentID: intent, Reason: "not_carried_forward"})}
	bad.Records = append(bad.Records, early)
	fxF5Check(t, !fxF5Outstanding(bad, signed, tenant, target, actor, intent, before), "structural predicate accepted copied early terminal")
	fxF5Receipt(t, "rejected copied early terminal", early)
}

func fxF5Admitted(t *testing.T, before, after fxF5Chain, tenant, rid string, gen uint64) {
	t.Helper()
	fxF5Extend(t, before, after, 2)
	fxF5Check(t, rid != "" && gen == before.Head.CompletionCount+1 &&
		after.Head.RecoveryActive && after.Head.ControlSlot == (authority.ControlSlot{Kind: "recovery", ID: rid, Generation: gen, Stage: "admitted"}) &&
		after.Head.AuthorityHead == before.Head.AuthorityHead && after.Head.AuthorityHeadDigest == before.Head.AuthorityHeadDigest,
		"exact returned recovery identity did not own the unheld admission")
	var p1 authority.Record
	matches := 0
	for _, r := range after.Records {
		if r.Kind != authority.KindRecoveryAdmission {
			continue
		}
		p := fxF5Decode[authority.RecoveryAdmissionPayload](t, r.Payload)
		if p.RecoveryID == rid {
			fxF5Check(t, p.Generation == gen, "stale admission reused returned owner")
			p1 = r
			matches++
		}
	}
	fxF5Check(t, matches == 1 && p1.Slot >= 2 && p1.Slot == after.Head.SlotHead && p1.TenantID == tenant,
		"missing, duplicate or stale P1 in complete verified chain")
	p0 := after.Records[p1.Slot-2]
	p := fxF5Decode[authority.FencePendingPayload](t, p0.Payload)
	want := authority.RecoveryAdmissionPayload{RecoveryID: rid, Generation: gen, PriorLineage: before.Head.ActiveLineage}
	bind := authority.AdmissionBinding{Kind: "recovery", ID: rid, Generation: gen}
	req := p.Request
	fxF5Check(t, p0.Kind == authority.KindFencePending && p0.TenantID == tenant && p0.Slot+1 == p1.Slot &&
		p0.Position == 0 && p0.GoverningDigest == authority.ZeroDigest && p0.DBBinding == "" && p0.PrevDigest == before.last().Digest && p1.PrevDigest == p0.Digest && p.ControlClass == "recovery" && p.OpID == rid && p.Generation == gen,
		"P0 at exact P1 predecessor slot does not bind owner and predecessor")
	for _, r := range before.Records {
		if r.Kind == authority.KindFencePending {
			old := fxF5Decode[authority.FencePendingPayload](t, r.Payload)
			fxF5Check(t, old.ControlClass != "recovery" || old.OpID != rid, "stale P0 for same recovery owner")
		}
	}
	fxF5Check(t, req.ExpectedSlot == p1.Slot && req.ExpectedAuthorityHead == before.Head.AuthorityHead &&
		req.Admission != nil && *req.Admission == bind && req.Kind == p1.Kind && req.TenantID == p1.TenantID &&
		req.Position == p1.Position && p1.Position == 0 && req.GoverningDigest == p1.GoverningDigest &&
		p1.GoverningDigest == authority.ZeroDigest && req.DBBinding == p1.DBBinding && p1.DBBinding == "" &&
		bytes.Equal(req.Payload, p1.Payload) && bytes.Equal(p1.Payload, fxF5JSON(t, want)),
		"recorded P0 request does not exactly match P1 protocol fields and real baseline")
	fxF5Receipt(t, "same-chain unheld admission P0/P1", struct {
		P0, P1  authority.Record
		Request authority.AppendRequest
	}{p0, p1, req})
}

func fxF5Complete(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, svc *recovery.Service, scope fxF5Scope,
	before fxF5Chain, cap *recovery.Capture, step recovery.StepPlan, fence authority.RecoveryFencePayload) fxF5Chain {
	t.Helper()
	tenant := fx.http.e.tenant
	rid, gen, fid := cap.RecoveryID, cap.Generation, cap.FenceID
	fxF5Must(t, svc.Attest(ctx, tenant, rid, gen))
	attested := fxF5ReadChain(t, ctx, fx.operator, tenant, "signed attestation")
	fxF5Extend(t, before, attested, 1)
	att := attested.last()
	p := fxF5Decode[authority.RecoveryAttestationPayload](t, att.Payload)
	post, err := records.GoverningDigest(ctx, fx.guarded, tenant)
	fxF5Must(t, err)
	disposition := authority.Digest(sha256.Sum256(append([]byte(step.Disposition), 0)))
	empty := authority.Digest(sha256.Sum256(nil))
	fxF5Check(t, att.Kind == authority.KindRecoveryAttestation && att.Position == before.Head.AuthorityHead+1 &&
		att.Position == attested.Head.AuthorityHead && att.Digest == attested.Head.AuthorityHeadDigest && attested.Head.AttestationHead &&
		att.CompletionRoot == before.Head.CompletionRoot && attested.Head.CompletionRoot == before.Head.CompletionRoot &&
		att.GoverningDigest == post && p.RecoveryID == rid && p.Generation == gen && p.FenceID == fid &&
		p.GapFrom == fence.GapFrom && p.GapTo == fence.GapTo && p.DispositionDigest == disposition &&
		p.PostRecoveryDigest == post && attested.Head.PostRecoveryDigest == post && post == step.AfterDigest &&
		p.AuditGapDigest == empty && p.RetainedDigest == empty && p.InvalidatedDigest == empty &&
		p.NewLineage == authority.ZeroDigest && p.IntentID == "" && len(p.CompletionProvenance) == 0 &&
		attested.Head.RecoveryActive && len(attested.Head.UnresolvedIntents) == 0 &&
		attested.Head.ControlSlot == (authority.ControlSlot{Kind: "recovery", ID: rid, Generation: gen, Stage: "attested"}),
		"exact signed attestation/owner/position/disposition/governing binding failed")
	fxF5Disabled(t, ctx, fx.audit, scope)

	fxF5Must(t, svc.Complete(ctx, tenant, rid, gen))
	done := fxF5ReadChain(t, ctx, fx.operator, tenant, "signed completion")
	fxF5Extend(t, attested, done, 1)
	terminal := done.last()
	cp := fxF5Decode[authority.RecoveryCompletePayload](t, terminal.Payload)
	imageFrame := fxF5JSON(t, []any{"pp10-recovery-image-v1", att.DeploymentID, tenant, rid, gen, fid, scope.Lineage,
		scope.Engine.System, scope.Engine.Database, scope.Engine.Schema})
	imageGeneration := authority.Digest(sha256.Sum256(imageFrame)).String()
	tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: fid, AttestationPosition: att.Position, AttestationDigest: att.Digest,
		CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID, ImageGeneration: imageGeneration}
	fxF5Check(t, terminal.Kind == authority.KindRecoveryComplete && terminal.Position == 0 && terminal.PrevDigest == att.Digest &&
		cp.RecoveryID == rid && cp.Generation == gen && cp.FenceID == fid && cp.AttestationPosition == att.Position &&
		cp.AttestationDigest == att.Digest && cp.CompletionID != "" && cp.AuditID != "" && cp.ImageGeneration == imageGeneration &&
		cp.PriorRoot == attested.Head.CompletionRoot && authority.CompletionReceiptDigest(tuple) == cp.ReceiptDigest &&
		authority.FoldRoot(cp.PriorRoot, tuple) == cp.NewRoot && done.Head.CompletionRoot == cp.NewRoot &&
		done.Head.CompletionCount == attested.Head.CompletionCount+1 && done.Head.AuthorityHead == att.Position &&
		done.Head.AuthorityHeadDigest == att.Digest && done.Head.ControlSlot == (authority.ControlSlot{}) &&
		!done.Head.RecoveryActive && len(done.Head.UnresolvedIntents) == 0 && done.Head.ActiveLineage == scope.Lineage,
		"exact signed completion, attestation, image generation or root mismatch")

	type completionPG struct {
		Position                           uint64
		Record, Receipt, Root, AuditDigest []byte
		AuditID                            int64
		Payload                            json.RawMessage
		Action, Outcome                    string
	}
	var pg completionPG
	fxF5Must(t, fx.guarded.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,
		c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c
		JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id
		WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).
		Scan(&pg.Position, &pg.Record, &pg.Receipt, &pg.Root, &pg.AuditID, &pg.Payload, &pg.Action, &pg.Outcome, &pg.AuditDigest))
	markers := fxF5Image(t, ctx, fx.guarded, tenant)
	fxF5Check(t, fxF5Decode[authority.RecoveryCompletePayload](t, pg.Payload) == cp &&
		pg.Position == att.Position && bytes.Equal(pg.Record, att.Digest[:]) && bytes.Equal(pg.Receipt, cp.ReceiptDigest[:]) &&
		bytes.Equal(pg.Root, cp.NewRoot[:]) && fmt.Sprint(pg.AuditID) == cp.AuditID && pg.Action == "completion" &&
		pg.Outcome == "allow" && bytes.Equal(pg.AuditDigest, pg.Receipt) && fxF5Agrees(markers, done.Head),
		"actual guarded PG S6 acknowledgment, receipt, audit and cursor differ from signed completion")
	fxF5Receipt(t, "guarded completion tuple", struct {
		PG      completionPG
		Tuple   authority.CompletionTuple
		Markers fxF5Markers
	}{pg, tuple, markers})
	fxF5Disabled(t, ctx, fx.audit, scope)
	fxF5Gate(t, ctx, fx, records.GateOpenCurrent, "completed owner, before readmission")
	return done
}

func fxF5Recover(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, scope fxF5Scope, b *membershipHTTP,
	aPool, bPool *pgxpool.Pool, aPID, bPID fxF5Backend, image fxF5Markers, unresolved fxF5Chain, signed authority.Record,
	h records.SyntheticRequestResult, applied string, recensus func(bool) fxF5Scope) (fxF5Chain, fxF5Drain) {
	t.Helper()
	tenant := fx.http.e.tenant
	intent := fxF5Decode[authority.IntentPayload](t, signed.Payload).IntentID
	actor := fx.http.e.users["erin"]
	svc := replayRecovery(t, fx)
	// This is the unheld real replayBarrierStart sequence. Recovery
	// admission returns the identity; it does not expose a wire request.
	rid, gen, err := svc.Admission(ctx, tenant)
	fxF5Must(t, err)
	admitted := fxF5ReadChain(t, ctx, fx.operator, tenant, "unheld recovery admission")
	fxF5Admitted(t, unresolved, admitted, tenant, rid, gen)
	fxF5RequireOutstanding(t, admitted, signed, tenant, h.ID, actor, intent, []byte(applied))

	drain := fxF5DrainServing(t, ctx, fx, scope, admitted.Head.ControlSlot, aPID, bPID, recensus, aPool, bPool, b.identity)
	opts := recovery.DrainOptions{OldLineageDigest: scope.Lineage, AdmissionBarrierVerified: true, Evidence: fxF5JSON(t, drain)}
	proof, err := svc.Drain(ctx, tenant, rid, opts)
	fxF5Must(t, err)
	var persisted, hash []byte
	var count int
	fxF5Must(t, fx.guarded.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND
		recovery_id=$2 AND generation=$3 AND action='drain' AND outcome='allow'`, tenant, rid, gen).Scan(&count))
	fxF5Must(t, fx.guarded.QueryRow(ctx, `SELECT evidence_payload,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND
		recovery_id=$2 AND generation=$3 AND action='drain' AND outcome='allow'`, tenant, rid, gen).Scan(&persisted, &hash))
	d := sha256.Sum256(persisted)
	fxF5Check(t, count == 1 && bytes.Equal(persisted, proof) && bytes.Equal(hash, d[:]), "committed drain proof not bound to exact recovered owner")
	fxF5Receipt(t, "committed positive drain proof", json.RawMessage(persisted))

	cap, err := svc.CaptureAndFence(ctx, tenant, rid, gen)
	fxF5Must(t, err)
	fxF5Check(t, cap != nil && cap.RecoveryID == rid && cap.Generation == gen && cap.FenceID != "" &&
		cap.ImagePosition == image.Position && bytes.Equal(cap.ImageDigest[:], image.Digest) && len(cap.Gap) == 0 &&
		reflect.DeepEqual(cap.Chain, admitted.Records) && slices.Equal(cap.UnresolvedIntents, []string{intent}),
		"real capture lacks exact restored image, owner and unresolved source intent")
	fenced := fxF5ReadChain(t, ctx, fx.operator, tenant, "signed captured fence")
	fxF5Extend(t, admitted, fenced, 1)
	f := fxF5Decode[authority.RecoveryFencePayload](t, fenced.last().Payload)
	gov, err := records.GoverningDigest(ctx, fx.guarded, tenant)
	fxF5Must(t, err)
	fxF5Check(t, fenced.last().Kind == authority.KindRecoveryFence && f.RecoveryID == rid && f.Generation == gen &&
		f.FenceID == cap.FenceID && f.ImagePosition == image.Position && f.ImageDigest == cap.ImageDigest &&
		f.BaselineDigest == gov && gov == cap.BaselineDigest && f.GapFrom == image.Position+1 && f.GapTo == image.Position &&
		slices.Equal(f.UnresolvedIntents, []string{intent}) && fenced.Head.RecoveryActive &&
		fenced.Head.ControlSlot == (authority.ControlSlot{Kind: "recovery", ID: rid, Generation: gen, Stage: "fenced"}),
		"signed fence does not bind the captured restored image and exact intent")
	fxF5RequireOutstanding(t, fenced, signed, tenant, h.ID, actor, intent, []byte(applied))
	fxF5Receipt(t, "signed capture source I_H and target H", struct {
		Capture *recovery.Capture
		Source  authority.Record
		Target  string
	}{cap, signed, h.ID})
	fxF5Disabled(t, ctx, fx.audit, scope)
	step := recovery.StepPlan{ID: "resolve-" + intent, Index: 0, Predecessor: "", Operation: "resolve_intent",
		BeforeDigest: gov, AfterDigest: gov, Affected: fxF5JSON(t, map[string]any{"intent_id": intent, "source_intent_digest": signed.Digest}),
		Rationale: "real uncommitted approve intent is not carried forward", IntentID: intent, Disposition: "not_carried_forward"}
	fxF5Must(t, svc.Step(ctx, tenant, rid, cap.FenceID, step))
	progressed := fxF5ReadChain(t, ctx, fx.operator, tenant, "verified prepare and subsequent progress")
	fxF5Extend(t, fenced, progressed, 2)
	prepRec, progressRec := progressed.Records[len(progressed.Records)-2], progressed.last()
	p := fxF5Decode[authority.ReplayPreparePayload](t, prepRec.Payload)
	fxF5Check(t, prepRec.Kind == authority.KindReplayPrepare && prepRec.Digest != authority.ZeroDigest &&
		p.RecoveryID == rid && p.Generation == gen && p.FenceID == cap.FenceID && p.StepID == step.ID && p.StepIndex == step.Index &&
		p.Predecessor == step.Predecessor && p.SourceIntentID == intent && p.Operation == step.Operation &&
		p.BeforeDigest == step.BeforeDigest && p.AfterDigest == step.AfterDigest && p.Rationale == step.Rationale &&
		bytes.Equal(p.Affected, step.Affected), "exact signed replay prepare mismatch")
	var index uint64
	var prepBytes, afterBytes []byte
	fxF5Must(t, fx.guarded.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, tenant, rid).Scan(&count))
	fxF5Must(t, fx.guarded.QueryRow(ctx, `SELECT step_index,prepare_digest,after_digest FROM synthetic_recovery_steps
		WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, rid, step.ID).Scan(&index, &prepBytes, &afterBytes))
	fxF5Check(t, count == 1 && index == step.Index && bytes.Equal(prepBytes, prepRec.Digest[:]) &&
		bytes.Equal(afterBytes, step.AfterDigest[:]), "committed unique PostgreSQL step receipt is not the exact prepare/after projection")
	receiptDigest := authority.Digest(sha256.Sum256(append(bytes.Clone(prepBytes), afterBytes...)))
	progress := fxF5Decode[authority.ReplayProgressPayload](t, progressRec.Payload)
	fxF5Check(t, progressRec.Kind == authority.KindReplayProgress && progressRec.PrevDigest == prepRec.Digest &&
		progress.RecoveryID == rid && progress.Generation == gen && progress.FenceID == cap.FenceID && progress.StepID == step.ID &&
		progress.PrepareDigest == prepRec.Digest && progress.AfterDigest == step.AfterDigest && progress.IntentID == intent &&
		progress.Disposition == step.Disposition && progress.ReceiptDigest == receiptDigest &&
		progressed.Head.RecoveryActive && progressed.Head.ControlSlot == (authority.ControlSlot{Kind: "recovery", ID: rid, Generation: gen, Stage: "replaying"}) &&
		len(progressed.Head.UnresolvedIntents) == 0 && progressed.Head.AuthorityHead == image.Position &&
		reflect.DeepEqual(image, fxF5Image(t, ctx, fx.guarded, tenant)),
		"matching progress did not prove resolution of I_H and exact committed SQL receipt")
	// The previously verified fenced head had I_H unresolved and exactly
	// one intervening prepare (not a terminal) precedes the progress slot.
	fxF5Receipt(t, "prepare committed receipt and resolving progress", struct {
		Prepare, Progress  authority.Record
		Index              uint64
		PGPrepare, PGAfter []byte
		Receipt            authority.Digest
	}{prepRec, progressRec, index, prepBytes, afterBytes, receiptDigest})
	fxF5Disabled(t, ctx, fx.audit, scope)
	return fxF5Complete(t, ctx, fx, svc, scope, progressed, cap, step, f), drain
}

func fxF5Live(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture, s pp10Surface) {
	t.Helper()
	table, id := "synthetic_read_grants", "id"
	switch s.ID {
	case "M":
		table = "synthetic_membership_grants"
	case "I":
		table, id = fxF5TargetTable, "grant_id"
	}
	var live bool
	fxF5Must(t, fx.audit.QueryRow(ctx, "SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM "+table+
		" WHERE tenant_id=$1 AND "+id+"=$2", fx.http.e.tenant, s.Grant).Scan(&live))
	fxF5Check(t, live, "release would no longer name a live, unrevoked G")
}

func fxF5NoPendingPG(t *testing.T, ctx context.Context, fx *pp10ContinuityFixture) {
	t.Helper()
	var pending int
	fxF5Must(t, fx.audit.QueryRow(ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pending))
	fxF5Check(t, pending == 0, "ordinary approve left a committed pending PG transition")
}

// Real controls for both measured refusal windows, on a separately seeded
// tenant and lineage. Signed bytes come from the real AC, not from either
// measured chain or the copied structural-negative vectors.
func fxF5IndependentControl(t *testing.T, r *drillRig, operator *authority.Client, surface string) (string, fxF5Chain) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	custody := fxF5NewCustody(t)
	preflight, cfg := fxF5DriverIdentity(t, ctx, r, custody)
	e := fxF5NewEnv(t, ctx, custody, preflight, cfg)
	admin := e.st.DB
	engine := fxF5EngineInfo(t, ctx, admin)
	fxF5Check(t, engine.Database == preflight.Database && engine.System == preflight.System &&
		engine.Admin == preflight.Admin && engine.Started.Equal(preflight.Started) &&
		strings.HasPrefix(engine.Schema, "charter_test_"), "independent control did not bind the preflight pgA")
	f, _ := fxF5Fixture(t, ctx, custody, e, engine)
	seed := fxF5SeedProjection(t, ctx, f, surface) // governing policy must exist before lineage bootstrap
	lineage, err := authority.GenerateLineageKey()
	fxF5Must(t, err)
	guarded, _ := fxF5OwnedPool(t, ctx, custody, admin, engine, "charter_syn_f5_guard_"+fxF5Suffix(t), "f5-guard-"+fxF5Suffix(t),
		"GRANT charter_synthetic_recovery")
	hs, err := handoff.NewService(operator, guarded)
	fxF5Must(t, err)
	fxF5Must(t, hs.Bootstrap(ctx, e.tenant, lineage.Digest()))
	control := fxF5ReadChain(t, ctx, operator, e.tenant, "independent real cryptographic control")
	fxF5Check(t, control.Head.AuthorityHead == 1 && control.Head.ActiveLineage == lineage.Digest(),
		"cryptographic control was not a real, distinct bootstrap chain")

	serving := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport).WithLineage(lineage)
	pool := fxF5Pool(t, ctx, custody, f.records, engine.Schema+"_f5_control", &fxF5Trace{tenant: e.tenant})
	fxF5Must(t, fxF5ClosePool(f.records)) // owned pool cleanup remains registered
	h := fxF5Stack(t, f, pool, serving)
	f.e.h = nil
	fx := &pp10ContinuityFixture{http: h, serving: serving, operator: operator, lineage: lineage, handoff: hs, guarded: guarded, audit: admin}
	var hold string
	if surface == "I" {
		hold = decodeMembership[map[string]string](t, h.call(t, "dave", "POST", "/v1/synthetic/holds",
			fmt.Sprintf(`{"matter_id":%q,"reason":"F5 isolated closed-gate audit control"}`, h.matter), 200))["hold_id"]
		fxF5Check(t, hold != "", "control has no actual inspection hold")
	}
	grants := []pp10Surface{
		fxF5SeedGrant(t, h, surface, hold, "control for original B refusal", seed),
		fxF5SeedGrant(t, h, surface, hold, "control for restored B prime refusal", seed),
	}
	fxF5Check(t, grants[0].Grant != "" && grants[1].Grant != "" && grants[0].Grant != grants[1].Grant, "closed-gate controls lack distinct actual grants")
	fxF5Gate(t, ctx, fx, records.GateOpenCurrent, "independent control open")
	before := fxF5ReadChain(t, ctx, operator, e.tenant, "independent control before admission")
	rid, gen, err := replayRecovery(t, fx).Admission(ctx, e.tenant)
	fxF5Must(t, err)
	closed := fxF5ReadChain(t, ctx, operator, e.tenant, "independent control owner closes serving gate")
	fxF5Admitted(t, before, closed, e.tenant, rid, gen)
	state := fxF5Gate(t, ctx, fx, records.GateRecoveryPending, "independent control closed")
	for i, g := range grants {
		fxF5Live(t, ctx, fx, g)
		before := fxF5ObserveAudit(t, ctx, fx, g)
		response := h.send(ctx, "alice", "GET", g.Path, "")
		after := fxF5ObserveAudit(t, ctx, fx, g)
		fxF5Refusal(t, fx, before, after, closed.Head, state, response, fmt.Sprintf("real tenant-isolated unknown control %d", i+1))
		fxF5Check(t, reflect.DeepEqual(closed, fxF5ReadChain(t, ctx, operator, e.tenant, "independent refusal did not change control chain")),
			"real closed-gate observer control changed the signed head")
	}
	return e.tenant, control
}

func fxF5Case(t *testing.T, r *drillRig, operator *authority.Client, surface string) {
	t.Helper()
	var controlTenant string
	var controlChain fxF5Chain
	fxF5Check(t, t.Run("independent-controls", func(t *testing.T) {
		controlTenant, controlChain = fxF5IndependentControl(t, r, operator, surface)
	}), "independent observer or cryptographic controls failed")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	custody := fxF5NewCustody(t)
	preflight, cfg := fxF5DriverIdentity(t, ctx, r, custody)
	e := fxF5NewEnv(t, ctx, custody, preflight, cfg)
	admin := e.st.DB
	engine := fxF5EngineInfo(t, ctx, admin)
	f, owned := fxF5Fixture(t, ctx, custody, e, engine)
	seed := fxF5SeedProjection(t, ctx, f, surface) // install governing policy before the signed boot image
	tenant := e.tenant

	lineage, err := authority.GenerateLineageKey()
	fxF5Must(t, err)
	guarded, guardOID := fxF5OwnedPool(t, ctx, custody, admin, engine, "charter_syn_f5_guard_"+fxF5Suffix(t), "f5-guard-"+fxF5Suffix(t),
		"GRANT charter_synthetic_recovery")
	guardName := guarded.Config().ConnConfig.User
	owned[guardName] = guardOID
	hs, err := handoff.NewService(operator, guarded)
	fxF5Must(t, err)
	fxF5Must(t, hs.Bootstrap(ctx, tenant, lineage.Digest()))
	sw := &pp10TransportSwitch{delegate: r.transport}
	serving := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, sw).WithLineage(lineage)
	ta, tb := &fxF5Trace{tenant: tenant}, &fxF5Trace{tenant: tenant}
	aPool := fxF5Pool(t, ctx, custody, f.records, engine.Schema+"_f5_a", ta)
	bPool := fxF5Pool(t, ctx, custody, f.records, engine.Schema+"_f5_b", tb)
	recensus := func(login bool) fxF5Scope {
		return fxF5Census(t, ctx, f, aPool, bPool, guarded, engine, lineage.Digest(), owned, custody.recoveryOID, login)
	}
	scope := recensus(true)
	fxF5Must(t, fxF5ClosePool(f.records)) // no alternate serving entrypoint
	a, b := fxF5Stack(t, f, aPool, serving), fxF5Stack(t, f, bPool, serving)
	f.h, f.foreign = nil, nil
	f.e.h = nil // the owner-backed generic test handler is not a serving entrypoint
	fx := &pp10ContinuityFixture{http: a, serving: serving, operator: operator, lineage: lineage, handoff: hs, guarded: guarded, audit: admin}
	fxF5Receipt(t, "handler route/custody", struct {
		Tenant, Approver, Reader string
		A, B, Identity           fxF5PoolBinding
		Lineage                  authority.Digest
	}{tenant, a.e.users["erin"], b.e.users["alice"], fxF5Binding("A records", aPool), fxF5Binding("B records", bPool),
		fxF5Binding("A and B identity", b.identity), lineage.Digest()})

	hold := decodeMembership[map[string]string](t, a.call(t, "dave", "POST", "/v1/synthetic/holds",
		fmt.Sprintf(`{"matter_id":%q,"reason":"F5 exact approve rollback"}`, a.matter), 200))["hold_id"]
	fxF5Check(t, hold != "", "no held inspection fixture")
	// H is an inspection request for all four release surfaces. A separately
	// approved twin proves this exact scope and approver are viable while H
	// itself never acquires a grant. G is always separate from that twin.
	twin := fxF5RequestInspection(t, a, hold, "independent positive approve on identical scope")
	path, body := fxF5ApprovePath(twin)
	twinGrant := decodeMembership[records.SyntheticGrant](t, a.call(t, "erin", "POST", path, body, 201))
	fxF5Check(t, twinGrant.ID != "", "independent same-scope real approve did not make a grant")
	s := fxF5SeedGrant(t, a, surface, hold, "F5 measured G", seed)
	ctrl := []pp10Surface{
		fxF5SeedGrant(t, a, surface, hold, "F5 control for original waiter", seed),
		fxF5SeedGrant(t, a, surface, hold, "F5 control for restored release", seed),
	}
	fxF5Check(t, s.Grant != "" && ctrl[0].Grant != "" && ctrl[1].Grant != "" && s.Grant != ctrl[0].Grant &&
		s.Grant != ctrl[1].Grant && ctrl[0].Grant != ctrl[1].Grant && s.Grant != twinGrant.ID, "G and control grants are not isolated")
	h := fxF5RequestInspection(t, a, hold, "F5 real pending H")
	fxF5Check(t, h.ID != twin.ID && h.ID != s.Grant, "H is not separate from the granted requests")
	hRow, applied := fxF5Target(t, ctx, fx, h)
	witness := q06q11Witness(t, fx, []pp10Surface{s})
	baseline := fxF5ReadChain(t, ctx, operator, tenant, "actual current pre-approve chain")
	fxF5Check(t, controlTenant != "" && controlTenant != tenant && controlChain.Head.ActiveLineage != lineage.Digest(),
		"cryptographic control shares the measured tenant or lineage")
	fxF5Must(t, fxF5Verify(operator, controlTenant, controlChain))
	// Test the actual verifier with genuinely signed records and the wrong
	// independently observed head, without editing any signed bytes.
	wrongHead := operator.VerifyChain(controlChain.Records, baseline.Head)
	wrongTenant := fxF5Verify(operator, tenant, controlChain)
	fxF5Check(t, wrongHead != nil && wrongTenant != nil, "cryptographic or tenant binding accepted the wrong real control chain")
	fxF5Receipt(t, "rejected independently signed control paired with measured identity",
		struct{ ControlTenant, MeasuredTenant, WrongHead, WrongTenant string }{controlTenant, tenant, wrongHead.Error(), wrongTenant.Error()})
	image := fxF5Image(t, ctx, admin, tenant)
	fxF5Check(t, fxF5Agrees(image, baseline.Head) && image.Position > 0 && len(baseline.Head.UnresolvedIntents) == 0 &&
		baseline.Head.ControlSlot == (authority.ControlSlot{}) && !baseline.Head.RecoveryActive &&
		baseline.Head.ActiveLineage == lineage.Digest(), "baseline PG image and authenticated AC are not exactly current")
	fxF5Receipt(t, "baseline position/ack/digest/root N and witnessed H/G", struct {
		Image     fxF5Markers
		H         string
		G         pp10Surface
		Governing authority.Digest
		GrantRows map[string]string
	}{image, hRow, s, witness.governing, witness.rows})
	open := fxF5Gate(t, ctx, fx, records.GateOpenCurrent, "pre-approve opposite control")
	fxF5Allow(t, ctx, fx, b, s, baseline.Head, seed, "measured G real open projection")
	for i, c := range ctrl {
		fxF5Allow(t, ctx, fx, b, c, baseline.Head, seed, fmt.Sprintf("real zero-allow sensitivity control %d", i+1))
	}
	savedAudit := fxF5ObserveAudit(t, ctx, fx, s)
	fxF5Check(t, reflect.DeepEqual(baseline, fxF5ReadChain(t, ctx, operator, tenant, "chain after positive controls")), "allowed controls unexpectedly changed signed chain")
	fxF5NoPendingPG(t, ctx, fx)
	fxF5Quiescent(t, ctx, admin, scope, "pre-snapshot fixture quiescence")

	engine = fxF5Restart(t, ctx, r, "q08-snapshot", engine, admin, aPool, bPool, b.identity, guarded)
	aPID := fxF5BindMeasured(t, ctx, aPool, engine)
	bPID := fxF5BindMeasured(t, ctx, bPool, engine)
	fxF5Check(t, reflect.DeepEqual(image, fxF5Image(t, ctx, admin, tenant)) &&
		reflect.DeepEqual(savedAudit, fxF5ObserveAudit(t, ctx, fx, s)), "snapshot stop/start changed saved current image")
	fxF5Live(t, ctx, fx, s)
	q06q11RequireWitness(t, fx, witness, "F5 after snapshot restart")
	fxF5Check(t, reflect.DeepEqual(baseline, fxF5ReadChain(t, ctx, operator, tenant, "after snapshot restart before A")), "AC changed during PG snapshot")
	fxF5Receipt(t, "A approve(H), B release(G), after snapshot", struct {
		A, B fxF5Backend
		H    records.SyntheticRequestResult
		G    pp10Surface
	}{aPID, bPID, h, s})

	intercept := &fxF5Hold{base: r.transport, arrived: make(chan fxF5Wire, 1), release: make(chan struct{}), lost: make(chan time.Time, 1)}
	observer := &fxF5ChainObserver{base: r.transport}
	var wa, wb, wPrime *fxF5Worker
	var finishOnce sync.Once
	var finishErr error
	finish := func() error {
		finishOnce.Do(func() {
			intercept.end()
			sw.Use(r.transport)
			finishErr = fxF5CleanupWorkers(t, admin, engine, owned, []*fxF5Worker{wa, wb, wPrime}, aPool, bPool, b.identity)
		})
		return finishErr
	}
	custody.acquire("go_serving_transport_hold", tenant, finish)

	sw.Use(intercept)
	startA, startB := len(ta.snapshot()), len(tb.snapshot())
	raceCtx, raceCancel := context.WithTimeout(ctx, 5*time.Second)
	defer raceCancel()
	path, body = fxF5ApprovePath(h)
	wa = fxF5Launch(t, raceCtx, custody, finish, a, "erin", "POST", path, body)
	var wire fxF5Wire
	select {
	case wire = <-intercept.arrived:
	case <-wa.done:
		fxF5Recorder(t, "A returned before verified append hold", wa.poll())
		t.Fatal("real approve did not stay in flight for contention")
	case <-raceCtx.Done():
		t.Fatal("real approve timed out before accepted reply hold")
	}
	fxF5Receipt(t, "real signed Phase-0 request and held response", wire)
	fxF5Check(t, wire.Err == "" && wire.Status == http.StatusOK && !wire.AcceptedAt.IsZero(), "no genuine accepted response to drop")
	req := wire.Request
	accepted := fxF5Decode[authority.AppendResponse](t, wire.Reply)
	intentRecord := accepted.Record
	intent := fxF5Decode[authority.IntentPayload](t, intentRecord.Payload).IntentID
	fxF5Check(t, req.Kind == authority.KindIntent && req.Peer.Operator == nil && req.Peer.Lineage != nil && req.Peer.Lineage.Lineage() == lineage.Digest() &&
		req.TenantID == tenant && req.ExpectedAuthorityHead == image.Position &&
		req.ExpectedSlot == baseline.Head.SlotHead+1 && req.ExpectedSlot == intentRecord.Slot && req.Admission == nil &&
		req.Position == 0 && req.GoverningDigest == authority.ZeroDigest && req.DBBinding == "" &&
		intentRecord.Kind == req.Kind && intentRecord.TenantID == req.TenantID && intentRecord.Position == req.Position &&
		intentRecord.GoverningDigest == req.GoverningDigest && intentRecord.DBBinding == req.DBBinding &&
		intentRecord.DeploymentID == r.genesis.DeploymentID && intentRecord.DigestOf() == intentRecord.Digest &&
		intentRecord.VerifySignature(r.vk) && bytes.Equal(req.Payload, intentRecord.Payload), "wire request and signed AC success do not bind this Phase-0 intent")

	// No serving-credential probes here. Only this separate operator client
	// can observe the signed chain while A's accepted serving reply is held.
	inFlight := fxF5ReadChain(t, raceCtx, operator, tenant, "operator-only read while A response held")
	fxF5Extend(t, baseline, inFlight, 1)
	fxF5Check(t, reflect.DeepEqual(inFlight.last(), intentRecord) &&
		inFlight.Head.SlotHead == accepted.Head.SlotHead && inFlight.Head.AuthorityHead == accepted.Head.AuthorityHead &&
		inFlight.Head.AuthorityHeadDigest == accepted.Head.AuthorityHeadDigest &&
		inFlight.Head.CompletionRoot == accepted.Head.CompletionRoot && inFlight.Head.ControlSlot == accepted.Head.ControlSlot &&
		inFlight.Head.RecoveryActive == accepted.Head.RecoveryActive && slices.Equal(inFlight.Head.UnresolvedIntents, accepted.Head.UnresolvedIntents) &&
		inFlight.Head.ActiveLineage == lineage.Digest() && inFlight.Head.ControlSlot == (authority.ControlSlot{}) &&
		!inFlight.Head.RecoveryActive && fxF5Agrees(image, inFlight.Head), "operator did not see same accepted intent/head at position N")
	fxF5Check(t, fxF5Outstanding(inFlight, intentRecord, tenant, h.ID, a.e.users["erin"], intent, []byte(applied)), "held signed approve target/source mismatch")
	wb = fxF5Launch(t, raceCtx, custody, finish, b, "alice", "GET", s.Path, "")
	wait, waitErr := fxF5Wait(raceCtx, admin, wb, bPID, aPID, fxF5TenantSQL, "")
	fxF5RejectEarly(t, wait.AlreadyReturned, waitErr)
	fxF5Must(t, waitErr)
	fxF5Check(t, wait.Parked != nil && !wait.Parked.ObservedAt.Before(wire.AcceptedAt), "missing or incorrectly ordered park evidence")
	fxF5Receipt(t, "actual B tenant-row park blocked by A", wait.Parked)
	fxF5RejectEarly(t, wb.poll(), nil)
	fxF5Check(t, tb.activeTenantFence(bPID.PID, wb.id), "parked B query did not carry the exact measured tenant argument")
	fxF5Check(t, wa.poll() == nil, "approve returned before releasing the observed park")
	intercept.mu.Lock()
	extra := intercept.extra
	intercept.mu.Unlock()
	fxF5Check(t, extra == 0, "same-credential request attempted while A's reply was held")
	// B is still behind A's database fence, so it cannot use the serving
	// credential during this switch. A now gets only the transport error.
	fxF5RejectEarly(t, wb.poll(), nil)
	sw.Use(observer) // restore base forwarding, with passive observation only
	releasedAt := time.Now().UTC()
	intercept.end()
	fxF5Check(t, !releasedAt.Before(wait.Parked.ObservedAt), "reply released before exact lock observation")
	ra, err := wa.join(raceCtx)
	fxF5Recorder(t, "original A after accepted reply lost", ra)
	fxF5Must(t, err)
	fxF5Check(t, fxF5Body(ra, http.StatusServiceUnavailable, fxF5Unavailable), "A did not fail closed after the actual lost response")
	select {
	case lostAt := <-intercept.lost:
		fxF5Check(t, !lostAt.Before(releasedAt), "intent reply loss preceded the actual park/release")
		fxF5Receipt(t, "accepted response withheld and explicitly lost before A deadline", lostAt)
	default:
		t.Fatal("A saw context cancellation or an unrelated failure, not the injected transport error")
	}
	rb, err := wb.join(raceCtx)
	fxF5Recorder(t, "original B after A rollback", rb)
	fxF5Must(t, err)
	raceCancel()
	intercept.mu.Lock()
	extra = intercept.extra
	intercept.mu.Unlock()
	fxF5Check(t, extra == 0, "another same-credential request crossed the held window")
	fxF5Receipt(t, "exact post-park release timestamp and zero competing serving calls", struct {
		At             time.Time
		CompetingCalls int
	}{releasedAt, extra})
	fxF5Transaction(t, ta.snapshot()[startA:], aPID, wa.id, "ROLLBACK")
	bPending := fxF5Transaction(t, tb.snapshot()[startB:], bPID, wb.id, "COMMIT")
	observer.require(t, serving, wb.id, tenant, h.ID, a.e.users["erin"], intent, lineage.Digest(), releasedAt, bPending, inFlight, intentRecord, []byte(applied))

	fxF5Gate(t, ctx, fx, records.GateClosedTransition, "original contention after both calls")
	beforeRollback := fxF5ReadChain(t, ctx, operator, tenant, "after original B refusal, before rollback")
	fxF5Check(t, reflect.DeepEqual(inFlight, beforeRollback), "AC changed during A error, original B refusal or ordinary resolver")
	fxF5RequireOutstanding(t, beforeRollback, intentRecord, tenant, h.ID, a.e.users["erin"], intent, []byte(applied))
	originalAudit := fxF5Refusal(t, fx, savedAudit, fxF5ObserveAudit(t, ctx, fx, s), beforeRollback.Head,
		records.GateClosedTransition, rb, "original contested B refusal before rollback")
	gotH, _ := fxF5Target(t, ctx, fx, h)
	fxF5Check(t, hRow == gotH && reflect.DeepEqual(image, fxF5Image(t, ctx, admin, tenant)), "A did not roll back at exact PG baseline")
	fxF5NoPendingPG(t, ctx, fx)
	fxF5Quiescent(t, ctx, admin, scope, "positive quiescence after both original calls", aPID, bPID)

	engine = fxF5Restart(t, ctx, r, "q08-rollback", engine, admin, aPool, bPool, b.identity, guarded)
	restoredA, restoredB := fxF5BindMeasured(t, ctx, aPool, engine), fxF5BindMeasured(t, ctx, bPool, engine)
	fxF5Check(t, restoredA.Started.After(aPID.Started) && restoredB.Started.After(bPID.Started), "old request backend survived physical rollback")
	fxF5Check(t, reflect.DeepEqual(image, fxF5Image(t, ctx, admin, tenant)), "rollback did not restore position/ack/digest/root N")
	fxF5Live(t, ctx, fx, s)
	gotH, _ = fxF5Target(t, ctx, fx, h)
	fxF5Check(t, hRow == gotH, "physical rollback changed pending target H")
	q06q11RequireWitness(t, fx, witness, "F5 physical rollback reproduces actual G and governing image")
	fxF5NoPendingPG(t, ctx, fx)
	restoredAudit := fxF5ObserveAudit(t, ctx, fx, s)
	fxF5Check(t, reflect.DeepEqual(savedAudit, restoredAudit), "physical image retained original B's post-snapshot audit")
	restored := fxF5ReadChain(t, ctx, operator, tenant, "restored PG, same exact durable outstanding AC intent")
	fxF5Check(t, reflect.DeepEqual(beforeRollback, restored), "independently hosted AC did not survive PG rollback unchanged")
	fxF5RequireOutstanding(t, restored, intentRecord, tenant, h.ID, a.e.users["erin"], intent, []byte(applied))
	closed := fxF5Gate(t, ctx, fx, records.GateClosedTransition, "restored-current image")
	fxF5Check(t, !fxF5GateMatches(open, records.GateClosedTransition) && !fxF5GateMatches(closed, records.GateOpenCurrent) &&
		!fxF5Outstanding(baseline, intentRecord, tenant, h.ID, a.e.users["erin"], intent, []byte(applied)),
		"independently signed opposite head/gate did not reject the same outstanding/closed predicates")
	fxF5Receipt(t, "opposite real open/head and closed/head sensitivity", struct {
		Open, Closed         records.GateState
		OpenHead, ClosedHead authority.HeadInfo
	}{
		open, closed, baseline.Head, restored.Head,
	})
	fxF5Check(t, reflect.DeepEqual(restored, fxF5ReadChain(t, ctx, operator, tenant, "closed gate bracket before fresh B prime")), "direct gate changed restored head")
	bPrimeCtx, bPrimeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer bPrimeCancel()
	bPrimeStart := len(tb.snapshot())
	wPrime = fxF5Launch(t, bPrimeCtx, custody, finish, b, "alice", "GET", s.Path, "")
	bPrime, err := wPrime.join(bPrimeCtx)
	fxF5Recorder(t, "original restored B prime response", bPrime)
	fxF5Must(t, err)
	fxF5Check(t, bPrimeCtx.Err() == nil, "fresh restored release exceeded real request deadline")
	bPrimeCancel()
	primePending := fxF5Transaction(t, tb.snapshot()[bPrimeStart:], restoredB, wPrime.id, "COMMIT")
	observer.require(t, serving, wPrime.id, tenant, h.ID, a.e.users["erin"], intent, lineage.Digest(), releasedAt, primePending, restored, intentRecord, []byte(applied))
	freshAudit := fxF5Refusal(t, fx, restoredAudit, fxF5ObserveAudit(t, ctx, fx, s), restored.Head, closed, bPrime,
		"distinct post-restore B prime refusal")
	fxF5Check(t, !reflect.DeepEqual(originalAudit, freshAudit), "post-restore response was not attributed to a distinct actual audit write")
	fxF5Receipt(t, "separate physical phase audit identities", struct {
		Before, After   fxF5AuditRow
		Original, Fresh fxF5Backend
	}{originalAudit, freshAudit, bPID, restoredB})
	afterFresh := fxF5ReadChain(t, ctx, operator, tenant, "after fresh B prime, before operator recovery")
	fxF5Check(t, reflect.DeepEqual(restored, afterFresh), "ordinary approve resolver did not preserve unresolved intent")
	fxF5RequireOutstanding(t, afterFresh, intentRecord, tenant, h.ID, a.e.users["erin"], intent, []byte(applied))
	fxF5Check(t, fxF5Gate(t, ctx, fx, records.GateClosedTransition, "post-release bracket") == closed, "restored release did not preserve direct closed classification")
	fxF5Quiescent(t, ctx, admin, scope, "post-restore release quiescent before admission", restoredA, restoredB)
	scope.Engine = engine
	done, drain := fxF5Recover(t, ctx, fx, scope, b, aPool, bPool, restoredA, restoredB, image, afterFresh, intentRecord, h, applied, recensus)

	// All credentials remain disabled on every recovery error. If a later
	// readmission check fails, close those same owned logins again prior to
	// pool teardown, without ever changing an unknown role/OID.
	defer func() {
		if !t.Failed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, want := range scope.Roles {
			got, err := fxF5RoleInfo(ctx, admin, want.Name)
			if err != nil || got.OID != want.OID {
				t.Errorf("will not close readmission on unknown role/OID %s: %v", want.Name, err)
				continue
			}
			if got.Login {
				if _, err = admin.Exec(ctx, "ALTER ROLE "+pgx.Identifier{want.Name}.Sanitize()+" NOLOGIN"); err != nil {
					t.Errorf("close failed readmission %s: %v", want.Name, err)
				}
			}
		}
	}()
	fxF5Check(t, reflect.DeepEqual(done, fxF5ReadChain(t, ctx, operator, tenant, "exact completed recovery owner before readmission")),
		"completed owner/head changed before readmission")
	fxF5Readmit(t, ctx, admin, drain, recensus, aPool, bPool, b.identity)
	fxF5Live(t, ctx, fx, s)
	fxF5Allow(t, ctx, fx, b, s, done.Head, seed, "readmitted independently expected G projection")
	fxF5CompareCensus(t, scope, recensus(true), true)
	fxF5Quiescent(t, ctx, admin, scope, "readmission resource inventory")
	fxF5Check(t, reflect.DeepEqual(done, fxF5ReadChain(t, ctx, operator, tenant, "readmitted projection and exact completed owner")), "readmitted projection changed completed authority")
	gotH, _ = fxF5Target(t, ctx, fx, h)
	fxF5Check(t, hRow == gotH, "not_carried_forward incorrectly approved or changed H")
	for _, id := range []string{"scenario", "disclosure", "audit", "ac", "baseline", "readiness"} {
		t.Logf("FX_F5_CELL Q-23-c-%s.01 surface=%s assertions_observed", id, surface)
	}
}

func fxF5Row(t *testing.T, r *drillRig) string {
	// One allocator for this operator key across all cases. Constructed
	// exactly like drillRig.operatorClient without calling it, so the
	// base package's unused-diagnostic set stays identical.
	operator := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport).WithOperator(r.op)
	for _, surface := range []string{"M", "I", "L", "A"} {
		if !t.Run(surface, func(t *testing.T) { fxF5Case(t, r, operator, surface) }) {
			t.Fatalf("F5 %s did not qualify; will not advance the physical marker schedule", surface)
		}
	}
	return "four real approve/release races, pgA current-image rollback, exact refusals and signed guarded recovery/readmission"
}
