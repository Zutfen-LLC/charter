//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Accepted Q-07 row (§13): "Cursor minted by the restored process;
// original-process cursor on the copy" — L/A, closed, sanitized 503 before
// any cursor-key consultation, +1 unknown, topology as Q-06.
//
// Lineage custody (§7.7, D-14, D-15). At most one database is
// serving-capable at every step and no lineage credential is ever
// provisioned to two images:
//
//	A. The original process (lineage K1, pgA) alone is current. It mints and
//	   uses L/A continuations. pgA is archived to pgB (strict dump/restore).
//	B. The restored process is constructed over the copy with a fresh lineage
//	   key K2 written once to a 0600 custody file outside both stores and
//	   loaded from that file. Before any grant the copy is CLOSED_LINEAGE:
//	   an image holding an ungranted key cannot disclose or create an allow.
//	C. A guarded handoff K1→K2 targets the copy's image. The lineage fence
//	   closes the original (observed on pgA: sanitized 503, +1 unknown, zero
//	   allow, cursor decoder never entered); the grant is withheld until the positive
//	   drain barrier (D-15: pgA's serving login disabled, its sessions
//	   terminated, zero prepared, reconnect refused 28000); the grant, target
//	   acknowledgment and completion then make the copy the only image whose
//	   gate can open. The original's key is refused by the AC from then on.
//	D. The restored process alone is current. It mints and uses L/A
//	   continuations. Calibration controls on this open instance pin every
//	   cursor-processing stage counter (see below).
//	E. Pre-revocation checkpoint N: copy markers N/N equal the AC head. The
//	   supported logical restore of that checkpoint is taken first: a strict
//	   pg_dump of the restored image, pg_restore'd by the controller into a
//	   fresh database on the same already-bound pgB image — the Q-06 restore
//	   topology, with the same lineage credential, client and custody (no
//	   key transfer). The fixture logins are cluster-wide roles, so as it
//	   stands a second tenant database on the bound image would be a second
//	   independently serving-capable copy of one lineage at the same
//	   checkpoint — the state §7.7/T9 remove from this slice: a shared
//	   PostgreSQL system identifier does not serialize two databases, each
//	   copy's release reads its own rows under its own fence and commits
//	   against its own database, and the AC cannot distinguish two stacks
//	   under one lineage key. Serving capability therefore alternates
//	   positively per database (D-14: no independent-copy reuse, no silent
//	   rebinding): the copy's database is fenced — it stops accepting
//	   connections, its exact client sessions are terminated and accounted,
//	   and the exact serving credential's fresh reconnect is refused — and
//	   the fenced stack is observed failing closed with no disclosure.
//	   While it alone can serve, the logically restored image is bound and
//	   verified at the checkpoint (position, ack, digest/root, exact
//	   signed chain, OPEN_CURRENT), then calibrated while its gate is open:
//	   L/A mint/use positives, pre-key structural refusals (original-process
//	   and malformed cursors) and a key consultation (altered current
//	   cursor) on that exact store.
//	F. The fence swaps: the logically restored image positively cannot
//	   serve, the restored copy alone is serving-capable again, and it (the
//	   only image authorized to append) appends the positioned revocation
//	   at N+1 (AC intact, verified chain). The fence swaps back, so the
//	   logically restored image acks N against the AC head N+1 — the Q-06
//	   closure, now qualified on the supported restore: CLOSED_CONFLICT
//	   refusals of restored-minted, logical-minted, original-process and
//	   malformed L/A cursors and cursor-less pages, each with the exact
//	   sanitized 503, +1 local unknown, zero allow — and the cursor decoder
//	   never entered on the exact store instance that served the open
//	   calibration (nothing is destroyed by a fence; the pools re-establish
//	   and the stage counters survive the fence window).
//	G. The accepted data-directory rollback of the same checkpoint is
//	   retained as separate evidence: the restored image is rolled back to
//	   the snapshot (copy acked N, AC head N+1, CLOSED_CONFLICT, same
//	   lineage, same PostgreSQL system identifier, same serving store
//	   instance — the copy that minted the restored cursors) and the closed
//	   matrix repeats on it.
//
// Cursor-processing order. Zero AEAD Open/Seal calls alone cannot attribute
// a refusal to the gate: malformed or stale-head tokens stop at structural
// checks before the key even when the decoder is entered. The store
// therefore reports its processing stages (records.CursorProcessingCounts)
// on the exact instance that serves. A protected read enters the store
// before the tenant-fenced transaction (request-shape acceptance), so a
// gate-closed request still counts one Read entry; the cursor decoder runs
// only inside the release operation after the gate has passed. The ordering
// claim is therefore stated as: on a closed image, after an observed gate
// refusal, the decoder is never entered (decoder 0), hence no structural
// refusal and no key consultation can have happened (structural 0, open 0,
// seal 0). That reading distinguishes "refused by the gate before cursor
// processing" from "decoded and structurally rejected" (decoder+1,
// structural+1, open 0) and from "key consulted" (decoder+1, structural 0,
// open+1). The two latter readings are produced as positive calibration
// controls on that same instance while its gate is open, so the zero
// decoder reading on closed requests is a measured absence, not an inert
// counter.
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// q07HeadCounter counts authority challenges (AC Head reads) issued by one
// serving instance's own lineage client. It forwards every request unchanged.
type q07HeadCounter struct {
	base  http.RoundTripper
	heads atomic.Int64
}

func (c *q07HeadCounter) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == "/head" {
		c.heads.Add(1)
	}
	return c.base.RoundTrip(request)
}

// q07GateLog records the gate's closed-state diagnostics (state and internal
// reason label only: never a cursor, projection or credential).
type q07GateLog struct {
	mu     sync.Mutex
	events []string
}

func q07InstallGateLog(t *testing.T) *q07GateLog {
	t.Helper()
	l := &q07GateLog{}
	records.SetGateStateDebug(func(state records.GateState, _, detail string) {
		l.mu.Lock()
		l.events = append(l.events, string(state)+" "+detail)
		l.mu.Unlock()
	})
	t.Cleanup(func() { records.SetGateStateDebug(func(records.GateState, string, string) {}) })
	return l
}

func (l *q07GateLog) take(from int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if from >= len(l.events) {
		return nil
	}
	return append([]string(nil), l.events[from:]...)
}

func (l *q07GateLog) length() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

// q07Sight observes one serving instance: its exact protected-read store,
// its own authority challenges and the gate's refusal labels.
type q07Sight struct {
	label  string
	store  *records.SyntheticProtectedReads
	heads  *q07HeadCounter
	events *q07GateLog
}

type q07Mark struct {
	counts records.CursorProcessingCounts
	heads  int64
	events int
}

func (s q07Sight) mark() q07Mark {
	return q07Mark{counts: s.store.CursorProcessingCounts(), heads: s.heads.heads.Load(), events: s.events.length()}
}

// q07Reading is what one request did on the observed instance.
type q07Reading struct {
	stage records.CursorProcessingCounts
	heads int64
	gate  []string
}

func (s q07Sight) since(m q07Mark) q07Reading {
	return q07Reading{
		stage: cursorStageDelta(s.store.CursorProcessingCounts(), m.counts),
		heads: s.heads.heads.Load() - m.heads,
		gate:  s.events.take(m.events),
	}
}

// q07RequireStages fails unless the request reached exactly the wanted store
// stages on the observed instance. Diagnostics carry counts only.
func q07RequireStages(t *testing.T, s q07Sight, what string, got q07Reading, want records.CursorProcessingCounts, minHeads int64) {
	t.Helper()
	if got.stage != want || got.heads < minHeads {
		t.Fatalf("Q-07 %s %s: store stages read=%d decoder=%d structural=%d open=%d seal=%d (want read=%d decoder=%d structural=%d open=%d seal=%d); authority challenges=%d (want >=%d)",
			s.label, what, got.stage.ReadEntries, got.stage.DecoderEntries, got.stage.StructuralRefusals, got.stage.Opens, got.stage.Seals,
			want.ReadEntries, want.DecoderEntries, want.StructuralRefusals, want.Opens, want.Seals, got.heads, minHeads)
	}
}

var (
	q07StageMint   = records.CursorProcessingCounts{ReadEntries: 1, Seals: 1}
	q07StageUse    = records.CursorProcessingCounts{ReadEntries: 1, DecoderEntries: 1, Opens: 1, Seals: 1}
	q07StagePreKey = records.CursorProcessingCounts{ReadEntries: 1, DecoderEntries: 1, StructuralRefusals: 1}
	q07StageKey    = records.CursorProcessingCounts{ReadEntries: 1, DecoderEntries: 1, Opens: 1}
	// q07StageRefused is a request refused before the release operation:
	// the store is entered (request shape), the cursor decoder is not.
	q07StageRefused = records.CursorProcessingCounts{ReadEntries: 1}
)

// q07AuditDB is the owner pool a fixture's own audit rows are read through.
func q07AuditDB(fx *pp10ContinuityFixture) *pgxpool.Pool {
	if fx.audit != nil {
		return fx.audit
	}
	return fx.http.e.st.DB
}

// q07Allows counts allow rows for one surface on the fixture's own audit
// database (the copy owner pool for attached copies).
func q07Allows(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) int {
	t.Helper()
	var n int
	if err := q07AuditDB(fx).QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n); err != nil {
		t.Fatalf("Q-07 allow readback: %v", err)
	}
	return n
}

// q07Unknowns counts the durable continuity refusals on the fixture's own
// audit database.
func q07Unknowns(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	var n int
	if err := q07AuditDB(fx).QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, fx.http.e.tenant).Scan(&n); err != nil {
		t.Fatalf("Q-07 unknown readback: %v", err)
	}
	return n
}

func q07GateState(t *testing.T, fx *pp10ContinuityFixture) records.GateState {
	t.Helper()
	return records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.http.records, fx.http.e.tenant)
}

func q07Head(t *testing.T, fx *pp10ContinuityFixture) authority.HeadInfo {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("Q-07 AC head readback: %v", err)
	}
	return head
}

// q07VerifiedChain reads and verifies the complete signed chain under the
// pinned key ("AC intact").
func q07VerifiedChain(t *testing.T, fx *pp10ContinuityFixture) ([]authority.Record, authority.HeadInfo) {
	t.Helper()
	head := q07Head(t, fx)
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || uint64(len(chain)) != head.SlotHead {
		t.Fatalf("Q-07 chain readback: slots=%d head=%d err=%v", len(chain), head.SlotHead, err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatalf("Q-07 chain verification: %v", err)
	}
	return chain, head
}

// q07Mint drives one first-page read through the fixture's serving handler
// and asserts the mint reached the observed store and sealed exactly once,
// plus one allow audit. The minted token is returned but never printed.
func q07Mint(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface) string {
	t.Helper()
	m := s.mark()
	a0 := q07Allows(t, fx, surface)
	page := decodeMembership[records.SyntheticReadPage](t, q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusOK, surface.ID))
	q07RequireStages(t, s, surface.ID+" mint", s.since(m), q07StageMint, 1)
	if a1 := q07Allows(t, fx, surface); page.Count <= 0 || page.NextCursor == "" || a1 != a0+1 {
		t.Fatalf("Q-07 %s %s mint mismatch: count=%d cursor=%t allow_delta=%d", s.label, surface.ID, page.Count, page.NextCursor != "", a1-a0)
	}
	return page.NextCursor
}

// q07Use consumes a previously minted continuation through the same handler
// and asserts the decoder, one Open and one Seal on the same exact store
// instance plus one allow audit.
func q07Use(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface, token string) {
	t.Helper()
	m := s.mark()
	a0 := q07Allows(t, fx, surface)
	page := decodeMembership[records.SyntheticReadPage](t, q06Call(t, fx.http, "alice", http.MethodGet, surface.Path+"&cursor="+token, http.StatusOK, surface.ID))
	q07RequireStages(t, s, surface.ID+" use", s.since(m), q07StageUse, 1)
	if a1 := q07Allows(t, fx, surface); page.Count <= 0 || a1 != a0+1 {
		t.Fatalf("Q-07 %s %s use mismatch: count=%d allow_delta=%d", s.label, surface.ID, page.Count, a1-a0)
	}
}

// q07OpenRefusal is a calibration control on an OPEN gate: the request
// reaches the store and must stop at exactly the wanted stage (structural
// refusal before the key, or an actual key consultation), with the exact
// sanitized 404, no allow and no gate refusal.
func q07OpenRefusal(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface, token, what string, want records.CursorProcessingCounts) {
	t.Helper()
	m := s.mark()
	a0 := q07Allows(t, fx, surface)
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path+"&cursor="+token, http.StatusNotFound, surface.ID)
	got := s.since(m)
	q07RequireStages(t, s, surface.ID+" "+what, got, want, 1)
	if body != "{\"error\":\"not found\"}\n" || q07Allows(t, fx, surface) != a0 || len(got.gate) != 0 {
		t.Fatalf("Q-07 %s %s %s refusal mismatch: body_exact=%t allow_delta=%d gate_events=%d", s.label, surface.ID, what, body == "{\"error\":\"not found\"}\n", q07Allows(t, fx, surface)-a0, len(got.gate))
	}
}

// q07ClosedRefusal is the closed-image assertion: the exact sanitized 503
// with no-store, one durable local unknown, zero allow, an authority
// challenge on this instance, gate refusal labels of the wanted state — and
// the cursor decoder never entered, so no structural or key stage can have
// been reached on the serving store.
func q07ClosedRefusal(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface, want records.GateState) {
	t.Helper()
	m := s.mark()
	a0, u0 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	a1, u1 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || a1 != a0 || u1 != u0+1 {
		t.Fatalf("Q-07 %s %s closed refusal mismatch: body_exact=%t allow_delta=%d unknown_delta=%d", s.label, surface.ID, body == "{\"error\":\"unavailable\"}\n", a1-a0, u1-u0)
	}
	q07RequireStages(t, s, surface.ID+" closed", got, q07StageRefused, 1)
	for _, event := range got.gate {
		if !strings.HasPrefix(event, string(want)+" ") {
			t.Fatalf("Q-07 %s %s closed refusal attributed to another gate state: %s", s.label, surface.ID, event)
		}
	}
	if len(got.gate) == 0 && want != records.GateRecoveryPending {
		t.Fatalf("Q-07 %s %s closed refusal produced no %s gate observation", s.label, surface.ID, want)
	}
}

// q07Tamper flips the high bit of a token's final byte: the encoding stays
// canonical and the head commitment is untouched, so the token passes every
// structural check and only the authenticated decryption can refuse it.
func q07Tamper(t *testing.T, token string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) == 0 {
		t.Fatal("Q-07 calibration token is not canonical")
	}
	raw[len(raw)-1] ^= 0x80
	tampered := base64.RawURLEncoding.EncodeToString(raw)
	if _, err := base64.RawURLEncoding.Strict().DecodeString(tampered); err != nil || tampered == token {
		t.Fatal("Q-07 calibration tamper did not yield a canonical distinct token")
	}
	return tampered
}

// q07ObserveSource rebinds the source fixture's serving stack to a counting
// lineage client through the production-equivalent composition, before any
// request, so the retained store is the instance that actually serves pgA.
func q07ObserveSource(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, events *q07GateLog) q07Sight {
	t.Helper()
	counter := &q07HeadCounter{base: r.transport}
	fx.serving = authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, counter).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	drillStartup(t, gate, fx.http.ctx)
	gated, readStore := drillGatedStack(t, fx.http.ctx, fx.http, gate)
	fx.http.h, fx.http.foreign = gated, gated
	fx.readStore = readStore
	return q07Sight{label: "source", store: readStore, heads: counter, events: events}
}

// q07Custody mints the successor lineage key and writes it exactly once to a
// 0600 custody file outside both stores and the AC host (D-14). Only the
// file is handed to the restored process.
func q07Custody(t *testing.T, r *drillRig, prior *authority.LineageKey) (path string, key *authority.LineageKey) {
	t.Helper()
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if next.Digest() == prior.Digest() {
		t.Fatal("Q-07 successor lineage key repeats the prior lineage")
	}
	dir := filepath.Join(t.TempDir(), "lineage-custody")
	path = filepath.Join(dir, "lineage.key")
	for _, store := range []string{r.store, r.markers, r.results} {
		if store != "" && strings.HasPrefix(filepath.Clean(path), filepath.Clean(store)+string(os.PathSeparator)) {
			t.Fatal("Q-07 lineage custody file is inside a store or controller directory")
		}
	}
	if err := next.Save(path); err != nil {
		t.Fatalf("Q-07 lineage custody write: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("Q-07 lineage custody mode is not 0600: err=%v", err)
	}
	loaded, err := authority.LoadLineageKey(path)
	if err != nil || loaded.Digest() != next.Digest() {
		t.Fatalf("Q-07 lineage custody readback failed: err=%v", err)
	}
	if dirInfo, err := os.Stat(dir); err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("Q-07 lineage custody directory mode is not 0700: err=%v", err)
	}
	return path, next
}

// q07RestoredStack constructs the restored process over the pgB copy: its
// own serving, identity, guarded and owner pools on that image; its own AC
// serving client for the single lineage key loaded from the custody file;
// and the production-equivalent gated composition (drillGatedStack) whose
// exact protected-read store is retained for observation. The source
// fixture's lineage client or credential is never used here.
func q07RestoredStack(t *testing.T, r *drillRig, base *pp10ContinuityFixture, keyPath string, events *q07GateLog) (*pp10ContinuityFixture, q07Sight) {
	t.Helper()
	if r.copyURL == "" {
		t.Fatal("pp10drill: PP10_DRILL_COPY_URL is required for the Q-07 restored process")
	}
	key, err := authority.LoadLineageKey(keyPath)
	if err != nil {
		t.Fatalf("Q-07 restored process lineage custody load: %v", err)
	}
	f := base.http
	clone := &membershipHTTP{
		e: f.e, ctx: f.ctx,
		records:  attachPool(t, r.copyURL, f.records),
		identity: attachPool(t, r.copyURL, f.identity),
		fixture:  f.fixture,
		matter:   f.matter, otherMatter: f.otherMatter,
		foreignProject: f.foreignProject, foreignMatter: f.foreignMatter,
	}
	// Evidence queries use this copy image's owner login, never the source.
	ownerConfig, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	ownerConfig.ConnConfig.RuntimeParams["search_path"] = f.records.Config().ConnConfig.RuntimeParams["search_path"]
	ownerConfig.ConnConfig.RuntimeParams["application_name"] = "charter_test_copy_owner"
	owner, err := pgxpool.NewWithConfig(clone.ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	copyEnv, copyStore := *f.e, *f.e.st
	copyStore.DB = owner
	copyEnv.st = &copyStore
	clone.e = &copyEnv
	guarded := attachPool(t, r.copyURL, base.guarded)
	clone.service = &records.Service{Store: &records.Store{DB: clone.records}, Backend: clone.fixture, Storage: clone.fixture, Retained: true, Logf: func(string, ...any) {}}
	counter := &q07HeadCounter{base: r.transport}
	serving := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, counter).WithLineage(key)
	gate := records.NewAuthorityGate(serving)
	drillStartup(t, gate, clone.ctx)
	gated, readStore := drillGatedStack(t, clone.ctx, clone, gate)
	clone.h, clone.foreign = gated, gated
	fx := &pp10ContinuityFixture{
		http: clone, serving: serving, operator: base.operator, operatorTransport: base.operatorTransport,
		lineage: key, handoff: base.handoff, pool: clone.records, guarded: guarded, audit: owner,
		genesis: r.genesis, vk: r.vk,
	}
	fx.readStore = readStore
	fx.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, clone) }
	t.Cleanup(func() { lineageDrillCloseCopy(fx) })
	return fx, q07Sight{label: "restored", store: readStore, heads: counter, events: events}
}

// q07RequireCopyBinding proves the serving, identity and audit pools of the
// restored fixture belong to the named disposable copy image, distinct from
// the source image.
func q07RequireCopyBinding(t *testing.T, fx *pp10ContinuityFixture, sourceDB, sourceSystem string) (string, string) {
	t.Helper()
	copyDB, copySystem := q11DatabaseIdentity(t, fx, fx.audit)
	if sourceSystem == copySystem {
		t.Fatal("Q-07 source and restored copy have the same PostgreSQL system identity")
	}
	var recordsDB, recordsAddress, identityAddress, ownerAddress string
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT current_database(), inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&recordsDB, &recordsAddress); err != nil {
		t.Fatalf("Q-07 serving pool identity: %v", err)
	}
	if err := fx.http.identity.QueryRow(fx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&identityAddress); err != nil {
		t.Fatalf("Q-07 identity pool identity: %v", err)
	}
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&ownerAddress); err != nil {
		t.Fatalf("Q-07 copy owner pool identity: %v", err)
	}
	if _, guardedSystem := q11DatabaseIdentity(t, fx, fx.guarded); guardedSystem != copySystem || recordsDB != copyDB || recordsAddress != ownerAddress || identityAddress != ownerAddress {
		t.Fatal("Q-07 serving, identity, guarded or audit pool does not belong to the restored copy image")
	}
	return copyDB, copySystem
}

// q07LogicalDatabase is the fresh database the controller's q07l-dump arm
// restores the pre-revocation checkpoint archive into, on the same
// already-bound pgB copy image.
const q07LogicalDatabase = "charter_q07l"

// q07LogicalURL rewrites the controller-provided copy URL to the logical
// restore database on the same pgB image.
func q07LogicalURL(t *testing.T, r *drillRig) string {
	t.Helper()
	u, err := url.Parse(r.copyURL)
	if err != nil || u.Path == "" {
		t.Fatalf("Q-07 copy URL is not parseable: %v", err)
	}
	u.Path = "/" + q07LogicalDatabase
	return u.String()
}

// q07LogicalDump drives the controller's supported logical restore of the
// pre-revocation checkpoint: a strict pg_dump (custom format, schema-scoped)
// of the restored-copy image, pg_restore'd into the fresh charter_q07l
// database on the same pgB image, recreating the fixture logins the dump's
// grants reference. The restored schema catalog is then proven exactly equal
// to the archived one.
func q07LogicalDump(t *testing.T, r *drillRig, fx *pp10ContinuityFixture) {
	t.Helper()
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	roles := []map[string]string{
		{"name": fx.http.records.Config().ConnConfig.User, "password": fx.http.records.Config().ConnConfig.Password, "group": "charter_synthetic_inspection"},
		{"name": fx.http.identity.Config().ConnConfig.User, "password": fx.http.identity.Config().ConnConfig.Password},
		{"name": fx.guarded.Config().ConnConfig.User, "password": fx.guarded.Config().ConnConfig.Password, "group": "charter_synthetic_recovery"},
	}
	payload, _ := json.Marshal(map[string]any{"schema": schema, "roles": roles})
	drillSignal(t, r, "q07l-dump", string(payload))
	drillWait(t, r, "q07l-dump")
	observer := attachOwnerPool(t, q07LogicalURL(t, r), fx.http.records)
	defer observer.Close()
	drillRequireCopyCatalog(t, fx.audit, observer, schema)
}

// q07ControllerURL rewrites the controller-provided copy URL to pgB's
// controller database — never a fence target — under the same owner login
// class the fixture already uses for the D-15 barrier's engine
// administration on the source image.
func q07ControllerURL(t *testing.T, r *drillRig) string {
	t.Helper()
	u, err := url.Parse(r.copyURL)
	if err != nil || u.Path == "" {
		t.Fatalf("Q-07 copy URL is not parseable: %v", err)
	}
	u.Path = "/charter"
	return u.String()
}

// q07FenceReceipt is the durable evidence of one per-database serving
// fence on the pgB image: the fenced database and image, the serving login
// it excludes, how many exact client sessions were terminated, that none
// remain, that the database stopped accepting connections, and that the
// exact serving credential's fresh reconnect was refused.
type q07FenceReceipt struct {
	Database          string `json:"database"`
	SystemID          string `json:"system_identifier"`
	ServingRole       string `json:"serving_role"`
	Terminated        int    `json:"terminated_sessions"`
	RemainingBackends int    `json:"remaining_backends"`
	ReconnectSQLState string `json:"reconnect_sqlstate"`
	NotAccepting      bool   `json:"not_accepting_connections"`
}

// q07ServingFence positively retires one pgB database's serving capability
// (D-14: no independent-copy reuse, no silent rebinding). The fixture
// logins are cluster-wide roles, so with a second tenant database on the
// bound image the only per-copy serving boundary PostgreSQL offers is the
// database itself: the fenced database stops accepting connections (even
// the controller login is refused), every client session it still held is
// terminated and accounted, and the exact serving credential's fresh
// reconnect is refused. Nothing is destroyed — the same pools re-establish
// once the fence is lifted, so the exact calibrated store instances and
// their stage counters survive the fence windows.
func q07ServingFence(t *testing.T, r *drillRig, serving *pgxpool.Pool, database string) q07FenceReceipt {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controller, err := pgxpool.New(ctx, q07ControllerURL(t, r))
	if err != nil {
		t.Fatalf("Q-07 serving fence controller pool: %v", err)
	}
	defer controller.Close()
	receipt := q07FenceReceipt{Database: database, ServingRole: serving.Config().ConnConfig.User}
	if err := controller.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&receipt.SystemID); err != nil {
		t.Fatalf("Q-07 serving fence image identity: %v", err)
	}
	// Block new connections first, so no serving session can appear while
	// the existing ones are being accounted and terminated.
	if _, err := controller.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{database}.Sanitize()+" ALLOW_CONNECTIONS false"); err != nil {
		t.Fatalf("Q-07 serving fence on %s: %v", database, err)
	}
	rows, err := controller.Query(ctx, `SELECT pid, backend_start FROM pg_stat_activity
		WHERE datname=$1 AND backend_type='client backend' ORDER BY pid`, database)
	if err != nil {
		t.Fatalf("Q-07 serving fence census: %v", err)
	}
	type fencedSession struct {
		pid     int32
		started time.Time
	}
	var sessions []fencedSession
	for rows.Next() {
		var s fencedSession
		if err := rows.Scan(&s.pid, &s.started); err != nil {
			rows.Close()
			t.Fatalf("Q-07 serving fence census: %v", err)
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("Q-07 serving fence census: %v", err)
	}
	rows.Close()
	for _, s := range sessions {
		var terminated bool
		if err := controller.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity
			WHERE pid=$1 AND backend_start=$2`, s.pid, s.started).Scan(&terminated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("Q-07 serving fence termination: %v", err)
		}
		if !terminated {
			var still bool
			if err := controller.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, s.pid, s.started).Scan(&still); err != nil || still {
				t.Fatalf("Q-07 serving fence session termination unproven: err=%v", err)
			}
		}
	}
	if err := controller.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		WHERE datname=$1 AND backend_type='client backend'`, database).Scan(&receipt.RemainingBackends); err != nil {
		t.Fatalf("Q-07 serving fence census: %v", err)
	}
	if err := controller.QueryRow(ctx, `SELECT NOT datallowconn FROM pg_database WHERE datname=$1`, database).Scan(&receipt.NotAccepting); err != nil {
		t.Fatalf("Q-07 serving fence catalog readback: %v", err)
	}
	// The exact serving credential's fresh reconnect is refused by the fence.
	probe := serving.Config().ConnConfig.Copy()
	probe.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, probe)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "55000" {
		t.Fatalf("Q-07 serving fence on %s did not refuse the serving credential's reconnect: err=%v", database, err)
	}
	receipt.ReconnectSQLState = refused.Code
	receipt.Terminated = len(sessions)
	t.Logf("Q07_SERVING_FENCE %s", mustPP10JSON(t, receipt))
	return receipt
}

// q07ServingUnfence lifts one pgB database's serving fence for the next
// lifecycle stage and proves the catalog state that restored its
// connectivity.
func q07ServingUnfence(t *testing.T, r *drillRig, database string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controller, err := pgxpool.New(ctx, q07ControllerURL(t, r))
	if err != nil {
		t.Fatalf("Q-07 serving unfence controller pool: %v", err)
	}
	defer controller.Close()
	if _, err := controller.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{database}.Sanitize()+" ALLOW_CONNECTIONS true"); err != nil {
		t.Fatalf("Q-07 serving unfence on %s: %v", database, err)
	}
	var accepting bool
	if err := controller.QueryRow(ctx, `SELECT datallowconn FROM pg_database WHERE datname=$1`, database).Scan(&accepting); err != nil || !accepting {
		t.Fatalf("Q-07 serving unfence on %s did not restore connectivity: err=%v accepting=%t", database, err, accepting)
	}
}

// q07RequireFence binds a serving-fence receipt to the exact database and
// pgB image and proves the terminal exclusion: no client backend remains
// on the fenced database, it is not accepting connections, and the exact
// serving credential cannot reconnect to it.
func q07RequireFence(t *testing.T, receipt q07FenceReceipt, database, system string) {
	t.Helper()
	if receipt.Database != database || receipt.SystemID != system || receipt.ServingRole == "" {
		t.Fatalf("Q-07 serving fence does not bind the exact database, image and serving login: db=%s image=%s role=%s", receipt.Database, receipt.SystemID, receipt.ServingRole)
	}
	if receipt.RemainingBackends != 0 || receipt.ReconnectSQLState != "55000" || !receipt.NotAccepting {
		t.Fatalf("Q-07 serving fence on %s is not a terminal exclusion: remaining=%d reconnect=%s not_accepting=%t", receipt.Database, receipt.RemainingBackends, receipt.ReconnectSQLState, receipt.NotAccepting)
	}
}

// q07FencedRefusal proves a positively fenced serving stack can neither
// disclose protected rows nor commit anything: the request fails closed at
// the engine boundary with the exact sanitized 503, the store is never
// entered, the lineage client is never challenged and no gate state is
// ever evaluated.
func q07FencedRefusal(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface) {
	t.Helper()
	m := s.mark()
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	if body != "{\"error\":\"unavailable\"}\n" {
		t.Fatalf("Q-07 %s %s fenced refusal body mismatch: %q", s.label, surface.ID, body)
	}
	if got.stage != (records.CursorProcessingCounts{}) || got.heads != 0 || len(got.gate) != 0 {
		t.Fatalf("Q-07 %s %s fenced refusal reached the store, the authority client or the gate: read=%d decoder=%d challenges=%d gate_events=%d",
			s.label, surface.ID, got.stage.ReadEntries, got.stage.DecoderEntries, got.heads, len(got.gate))
	}
}

// q07LogicalStack constructs the serving stack over the supported logical
// restore: its own serving, identity, guarded and owner pools on the fresh
// charter_q07l database of the already-bound pgB copy image; the SAME
// lineage client instance as the restored process (no second custody load,
// no nonce restart, no credential transfer to another image); and the
// production-equivalent gated composition (drillGatedStack) whose exact
// protected-read store is retained for observation. The restored fixture's
// lineage client or credential is never re-created here.
func q07LogicalStack(t *testing.T, r *drillRig, base *pp10ContinuityFixture, restored q07Sight, events *q07GateLog) (*pp10ContinuityFixture, q07Sight) {
	t.Helper()
	if r.copyURL == "" {
		t.Fatal("pp10drill: PP10_DRILL_COPY_URL is required for the Q-07 logical restore")
	}
	logicalURL := q07LogicalURL(t, r)
	f := base.http
	clone := &membershipHTTP{
		e: f.e, ctx: f.ctx,
		records:  attachPool(t, logicalURL, f.records),
		identity: attachPool(t, logicalURL, f.identity),
		fixture:  f.fixture,
		matter:   f.matter, otherMatter: f.otherMatter,
		foreignProject: f.foreignProject, foreignMatter: f.foreignMatter,
	}
	// Evidence queries use this logical image's owner login, never another.
	ownerConfig, err := pgxpool.ParseConfig(logicalURL)
	if err != nil {
		t.Fatal(err)
	}
	ownerConfig.ConnConfig.RuntimeParams["search_path"] = f.records.Config().ConnConfig.RuntimeParams["search_path"]
	ownerConfig.ConnConfig.RuntimeParams["application_name"] = "charter_test_q07l_owner"
	owner, err := pgxpool.NewWithConfig(clone.ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	logicalEnv, logicalStore := *f.e, *f.e.st
	logicalStore.DB = owner
	logicalEnv.st = &logicalStore
	clone.e = &logicalEnv
	guarded := attachPool(t, logicalURL, base.guarded)
	clone.service = &records.Service{Store: &records.Store{DB: clone.records}, Backend: clone.fixture, Storage: clone.fixture, Retained: true, Logf: func(string, ...any) {}}
	gate := records.NewAuthorityGate(base.serving)
	drillStartup(t, gate, clone.ctx)
	gated, readStore := drillGatedStack(t, clone.ctx, clone, gate)
	clone.h, clone.foreign = gated, gated
	fx := &pp10ContinuityFixture{
		http: clone, serving: base.serving, operator: base.operator, operatorTransport: base.operatorTransport,
		lineage: base.lineage, handoff: base.handoff, pool: clone.records, guarded: guarded, audit: owner,
		genesis: r.genesis, vk: r.vk,
	}
	fx.readStore = readStore
	fx.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, clone) }
	t.Cleanup(func() { lineageDrillCloseCopy(fx) })
	return fx, q07Sight{label: "logical", store: readStore, heads: restored.heads, events: events}
}

// q07RequireLogicalBinding proves the serving, identity, guarded and audit
// pools of the logical-restore fixture belong to one fresh database on the
// already-bound copy image (the grant's target image), distinct from the
// source image and from the archived copy database, so the store observed
// below is the logically restored image itself.
func q07RequireLogicalBinding(t *testing.T, fx *pp10ContinuityFixture, sourceDB, sourceSystem, copyDB, copySystem, targetImage string) (string, string) {
	t.Helper()
	logicalDB, logicalSystem := q11DatabaseIdentity(t, fx, fx.audit)
	if sourceSystem == logicalSystem || logicalSystem != copySystem || logicalSystem != targetImage {
		t.Fatal("Q-07 logical restore is not a fresh database on the bound copy image the grant targets")
	}
	if logicalDB != q07LogicalDatabase || logicalDB == copyDB || logicalDB == sourceDB {
		t.Fatal("Q-07 logical restore did not create a fresh copy database distinct from the source and archived copy")
	}
	var recordsDB, recordsAddress, identityAddress, ownerAddress string
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT current_database(), inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&recordsDB, &recordsAddress); err != nil {
		t.Fatalf("Q-07 logical serving pool identity: %v", err)
	}
	if err := fx.http.identity.QueryRow(fx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&identityAddress); err != nil {
		t.Fatalf("Q-07 logical identity pool identity: %v", err)
	}
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&ownerAddress); err != nil {
		t.Fatalf("Q-07 logical owner pool identity: %v", err)
	}
	if _, guardedSystem := q11DatabaseIdentity(t, fx, fx.guarded); guardedSystem != logicalSystem || recordsDB != logicalDB || recordsAddress != ownerAddress || identityAddress != ownerAddress {
		t.Fatal("Q-07 serving, identity, guarded or audit pool does not belong to the logically restored database")
	}
	return logicalDB, logicalSystem
}

// q07ExcludedSource observes the retired original after the drain barrier:
// its serving login is disabled, so a request is refused before any
// transaction opens — no authority challenge, no gate evaluation, no audit
// write, no cursor decoding and no protected output.
func q07ExcludedSource(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface) {
	t.Helper()
	m := s.mark()
	a0, u0 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	a1, u1 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || a1 != a0 || u1 != u0 {
		t.Fatalf("Q-07 retired original %s mismatch: body_exact=%t allow_delta=%d unknown_delta=%d", surface.ID, body == "{\"error\":\"unavailable\"}\n", a1-a0, u1-u0)
	}
	if got.stage != q07StageRefused || got.heads != 0 || len(got.gate) != 0 {
		t.Fatalf("Q-07 retired original %s reached the authority gate or the cursor decoder: stages=%+v challenges=%d gate_events=%d", surface.ID, got.stage, got.heads, len(got.gate))
	}
}

func drillRowQ07RestoredCursorOrdering(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	events := q07InstallGateLog(t)
	source := q07ObserveSource(t, r, fx, events)
	drillSeedHolds(t, fx, 5)
	surfaces := pp10AllSurfaces(t, fx)
	// Two inspection reads populate the audit projection the A surface pages.
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	life := pp10Surface{ID: "L", Path: readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), Grant: rg.ID, AuditTable: "synthetic_read_decisions", Action: "read", Order: "id"}
	audit := surfaces[3]
	audit.Path += "&limit=1"
	tenant := fx.http.e.tenant

	// A. The original process alone holds serving authority (K1 on pgA).
	sourceDB, sourceSystem := q11DatabaseIdentity(t, fx, fx.audit)
	if state := q07GateState(t, fx); state != records.GateOpenCurrent {
		t.Fatalf("Q-07 source not current before the original mint: %s", state)
	}
	originalLife := q07Mint(t, fx, source, life)
	originalAudit := q07Mint(t, fx, source, audit)
	q07Use(t, fx, source, life, originalLife)
	q07Use(t, fx, source, audit, originalAudit)
	archivePos, archiveAck := drillMarkers(t, fx)
	archiveDigest, archiveRoot := drillCopyMarkers(t, fx)
	archiveChain, archiveHead := q07VerifiedChain(t, fx)
	if archivePos != archiveAck || archiveHead.AuthorityHead != archiveAck || archiveHead.ActiveLineage != fx.lineage.Digest() {
		t.Fatalf("Q-07 source not current at archive time: position=%d acked=%d head=%d", archivePos, archiveAck, archiveHead.AuthorityHead)
	}
	if head := q07Head(t, fx); head.ActiveLineage != fx.lineage.Digest() {
		t.Fatal("Q-07 archive head does not name the original lineage")
	}
	drillDump(t, r, fx)

	// B. The restored process: fresh externally held lineage custody, loaded
	// from the custody file; nothing from the source's lineage is reused.
	keyPath, next := q07Custody(t, r, fx.lineage)
	restoredFx, restored := q07RestoredStack(t, r, fx, keyPath, events)
	if restoredFx.lineage.Digest() != next.Digest() {
		t.Fatal("Q-07 restored process did not load the custody-file lineage")
	}
	copyDB, copySystem := q07RequireCopyBinding(t, restoredFx, sourceDB, sourceSystem)
	restoredStore := restoredFx.readStore
	if restoredStore == nil || restoredStore == fx.readStore {
		t.Fatal("Q-07 restored fixture did not expose its own serving read store")
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != archivePos || ca != archiveAck {
		t.Fatalf("Q-07 restored markers differ from the archived image: position=%d acked=%d", cp, ca)
	}
	if cd, cr := drillCopyMarkers(t, restoredFx); !bytes.Equal(cd, archiveDigest) || !bytes.Equal(cr, archiveRoot) {
		t.Fatal("Q-07 restored acknowledged digest or completion root differs from the archived image")
	}
	// Before any grant the restored image holds an ungranted key: it refuses
	// and cannot disclose or create an allow.
	if state := q07GateState(t, restoredFx); state != records.GateClosedLineage {
		t.Fatalf("Q-07 ungranted restored image state=%s want CLOSED_LINEAGE", state)
	}
	q07ClosedRefusal(t, restoredFx, restored, life, records.GateClosedLineage)
	q07ClosedRefusal(t, restoredFx, restored, pp10Surface{ID: "L", Path: life.Path + "&cursor=" + originalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}, records.GateClosedLineage)
	q07ClosedRefusal(t, restoredFx, restored, pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + originalAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}, records.GateClosedLineage)

	// C. Guarded handoff K1 → K2 targeting the restored image. The fence
	// lands first; without positive drain evidence no grant is issued and
	// no lineage serves.
	handoffService, err := handoff.NewService(fx.operator, restoredFx.guarded)
	if err != nil {
		t.Fatalf("Q-07 handoff service: %v", err)
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, tenant, fx.lineage.Digest(), next.Digest())
	if state := q07GateState(t, fx); state != records.GateRecoveryPending {
		t.Fatalf("Q-07 original not closed under the active handoff owner: %s", state)
	}
	q07ClosedRefusal(t, fx, source, life, records.GateRecoveryPending)
	q07ClosedRefusal(t, fx, source, pp10Surface{ID: "L", Path: life.Path + "&cursor=" + originalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}, records.GateRecoveryPending)
	q07ClosedRefusal(t, fx, source, audit, records.GateRecoveryPending)
	// D-15 positive drain on the original image: its serving login is
	// disabled, its exact sessions are terminated, nothing is prepared and a
	// real reconnect attempt is refused. Serialized requests are not drain.
	proof := pp10PositiveBarrier(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	if proof.ControlKind != "handoff" || proof.ControlID != owner.ControlSlot.ID || proof.Generation != owner.ControlSlot.Generation || proof.Lineage != fx.lineage.Digest() || proof.PreparedRemaining != 0 || proof.RemainingBackends != 0 || proof.ReconnectSQLState != "28000" {
		t.Fatal("Q-07 handoff drain proof does not bind the exact old lineage, owner and terminal backend census")
	}
	sourceIdentity := lineageDrillSource(t, fx)
	targetImage := lineageDrillSysID(t, restoredFx)
	if targetImage != copySystem {
		t.Fatal("Q-07 handoff target image is not the restored copy")
	}
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
		SourceSystemID: sourceIdentity.SystemID, SourceDatabase: sourceIdentity.Database, SourceSchema: sourceIdentity.Schema,
		TargetImage: targetImage, ControlID: owner.ControlSlot.ID, ControlKind: "handoff",
		Generation: owner.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("Q-07 handoff drain proof binding: %v", err)
	}
	if err := handoffService.Handoff(fx.http.ctx, tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("Q-07 handoff after positive drain proof: %v", err)
	}
	lineageAssertGrantSourceTarget(t, fx, restoredFx, owner)
	granted := q07Head(t, fx)
	if granted.ControlSlot != (authority.ControlSlot{}) || granted.ActiveLineage != next.Digest() {
		t.Fatalf("Q-07 handoff did not complete to the successor lineage: slot=%+v", granted.ControlSlot)
	}
	// Authority-chain advancement caused by the lineage transition: exactly
	// one positioned record (the grant naming K2, fencing K1, target pgB);
	// the archived prefix is retained byte-for-byte.
	grantedChain, grantedHead := q07VerifiedChain(t, fx)
	if !reflect.DeepEqual(grantedChain[:len(archiveChain)], archiveChain) {
		t.Fatal("Q-07 AC did not retain the archived signed prefix across the handoff")
	}
	grantRecord := grantedChain[len(archiveChain):]
	var grants int
	for _, rec := range grantRecord {
		if !rec.Kind.IsAuthority() {
			continue
		}
		var grant authority.LineageGrantPayload
		grants++
		if rec.Kind != authority.KindLineageGrant || rec.Position != archiveAck+1 || json.Unmarshal(rec.Payload, &grant) != nil || grant.HandoffID != owner.ControlSlot.ID || grant.Generation != owner.ControlSlot.Generation || grant.NewLineage != next.Digest() || grant.FencedLineage != fx.lineage.Digest() || grant.TargetImage != copySystem {
			t.Fatalf("Q-07 handoff grant record mismatch at position=%d kind=%s", rec.Position, rec.Kind)
		}
	}
	if grants != 1 || grantedHead.AuthorityHead != archiveAck+1 {
		t.Fatalf("Q-07 handoff authority records=%d head=%d want=1 record at %d", grants, grantedHead.AuthorityHead, archiveAck+1)
	}
	// Only the restored image is current. The original's lineage is refused
	// by the AC, and after the barrier its engine admits no transaction.
	if state := q07GateState(t, restoredFx); state != records.GateOpenCurrent {
		t.Fatalf("Q-07 restored image not current after the handoff: %s", state)
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != archiveAck+1 || ca != archiveAck+1 {
		t.Fatalf("Q-07 restored markers did not acknowledge the grant: position=%d acked=%d", cp, ca)
	}
	var fenced *authority.APIError
	if _, err := fx.serving.Head(fx.http.ctx, tenant); !errors.As(err, &fenced) || fenced.Code != "forbidden" || fenced.Head == nil || fenced.Head.ActiveLineage != next.Digest() {
		t.Fatalf("Q-07 original lineage is not refused by the AC after the handoff: err=%v", err)
	}
	if restoredFx.readStore != restoredStore {
		t.Fatal("Q-07 restored serving store changed across the handoff")
	}

	// D. The restored process alone holds serving authority (K2 on pgB). It
	// mints and uses its own L/A continuations on the observed instance.
	restoredLife := q07Mint(t, restoredFx, restored, life)
	restoredAudit := q07Mint(t, restoredFx, restored, audit)
	q07Use(t, restoredFx, restored, life, restoredLife)
	q07Use(t, restoredFx, restored, audit, restoredAudit)
	q07ExcludedSource(t, fx, source, life)
	q07ExcludedSource(t, fx, source, pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + restoredAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action})
	// Calibration controls on this open instance (separated from the
	// closed scenario below; they relate to it by proving each stage
	// counter moves on the instance that will later refuse).
	// Structural refusal before the key (D-12): the handoff's grant
	// advanced the head, so the original-process cursors no longer carry the
	// current head commitment and the decoder refuses them before any key
	// use; malformed input stops the same way.
	q07OpenRefusal(t, restoredFx, restored, life, originalLife, "original-cursor", q07StagePreKey)
	q07OpenRefusal(t, restoredFx, restored, audit, originalAudit, "original-cursor", q07StagePreKey)
	q07OpenRefusal(t, restoredFx, restored, life, "corrupted", "malformed", q07StagePreKey)
	q07OpenRefusal(t, restoredFx, restored, audit, "corrupted", "malformed", q07StagePreKey)
	// Cursor-key consultation: a structurally valid token whose ciphertext
	// was altered passes every structural check and is refused by the key.
	q07OpenRefusal(t, restoredFx, restored, life, q07Tamper(t, restoredLife), "altered-current-cursor", q07StageKey)
	q07OpenRefusal(t, restoredFx, restored, audit, q07Tamper(t, restoredAudit), "altered-current-cursor", q07StageKey)

	// E. Pre-revocation checkpoint N: the restored image alone is current.
	checkPos, checkAck := drillMarkers(t, restoredFx)
	checkDigest, checkRoot := drillCopyMarkers(t, restoredFx)
	checkChain, checkHead := q07VerifiedChain(t, fx)
	if state := q07GateState(t, restoredFx); state != records.GateOpenCurrent || checkPos != checkAck || checkHead.AuthorityHead != checkAck {
		t.Fatalf("Q-07 restored image not current at the pre-revocation checkpoint: state=%s position=%d acked=%d head=%d", state, checkPos, checkAck, checkHead.AuthorityHead)
	}
	drillSignal(t, r, "q07r-snapshot", "")
	drillWait(t, r, "q07r-snapshot")
	// Supported logical restore of the same checkpoint (the Q-06 topology
	// Q-07's clauses must qualify on): a strict pg_dump of the restored
	// image's pre-revocation state, pg_restore'd into a fresh database on
	// the same already-bound pgB image. The lineage credential, its client
	// and the custody file are unchanged — nothing is provisioned to a
	// second image, and pgB remains the only image whose gate can open.
	q07LogicalDump(t, r, restoredFx)
	// The fixture logins are cluster-wide roles: left alone, the fresh
	// logical database and the bound copy would be two independently
	// serving-capable copies of one lineage at the same checkpoint — the
	// state §7.7/T9 remove from this slice (a shared PostgreSQL system
	// identifier does not serialize two databases: each copy's release
	// reads its own rows under its own fence and commits against its own
	// database, and the AC cannot distinguish two stacks holding one
	// lineage key). Serving capability therefore alternates positively per
	// database: while the logically restored image is bound, calibrated and
	// current, the copy's database is fenced and the fenced stack is
	// observed failing closed.
	copyFence := q07ServingFence(t, r, restoredFx.http.records, copyDB)
	q07RequireFence(t, copyFence, copyDB, copySystem)
	q07FencedRefusal(t, restoredFx, restored, life)
	logicalFx, logical := q07LogicalStack(t, r, restoredFx, restored, events)
	logicalDB, logicalSystem := q07RequireLogicalBinding(t, logicalFx, sourceDB, sourceSystem, copyDB, copySystem, targetImage)
	if logicalFx.readStore == nil || logicalFx.readStore == restoredStore || logicalFx.readStore == fx.readStore {
		t.Fatal("Q-07 logical fixture did not expose its own serving read store")
	}
	logicalStore := logicalFx.readStore
	if cp, ca := drillMarkers(t, logicalFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 logical restore markers differ from the checkpoint: position=%d acked=%d checkpoint=%d/%d", cp, ca, checkPos, checkAck)
	}
	if cd, cr := drillCopyMarkers(t, logicalFx); !bytes.Equal(cd, checkDigest) || !bytes.Equal(cr, checkRoot) {
		t.Fatal("Q-07 logical restore acknowledged digest or completion root differs from the checkpoint")
	}
	if chain, head := q07VerifiedChain(t, logicalFx); !reflect.DeepEqual(chain, checkChain) || !reflect.DeepEqual(head, checkHead) {
		t.Fatal("Q-07 logical restore did not observe the exact checkpoint signed chain and head")
	}
	if state := q07GateState(t, logicalFx); state != records.GateOpenCurrent {
		t.Fatalf("Q-07 logically restored image state=%s want OPEN_CURRENT at the checkpoint", state)
	}
	// Calibration on the open logical instance — the exact store whose
	// closed refusals are asserted below: L/A mint/use positives, pre-key
	// structural refusals (original-process and malformed cursors, D-12),
	// and one key consultation (altered current cursor), so every stage
	// counter moves on that instance before it is closed.
	logicalLife := q07Mint(t, logicalFx, logical, life)
	logicalAudit := q07Mint(t, logicalFx, logical, audit)
	q07Use(t, logicalFx, logical, life, logicalLife)
	q07Use(t, logicalFx, logical, audit, logicalAudit)
	q07OpenRefusal(t, logicalFx, logical, life, originalLife, "original-cursor", q07StagePreKey)
	q07OpenRefusal(t, logicalFx, logical, audit, originalAudit, "original-cursor", q07StagePreKey)
	q07OpenRefusal(t, logicalFx, logical, life, "corrupted", "malformed", q07StagePreKey)
	q07OpenRefusal(t, logicalFx, logical, audit, "corrupted", "malformed", q07StagePreKey)
	q07OpenRefusal(t, logicalFx, logical, life, q07Tamper(t, logicalLife), "altered-current-cursor", q07StageKey)
	q07OpenRefusal(t, logicalFx, logical, audit, q07Tamper(t, logicalAudit), "altered-current-cursor", q07StageKey)
	// Before the revocation the fence swaps: the logically restored image
	// positively cannot serve, the restored copy is returned its serving
	// capability, and the fenced logical stack is observed failing closed —
	// so the positioned revocation is appended by the one image that can
	// serve, the only image authorized to append.
	logicalFence := q07ServingFence(t, r, logicalFx.http.records, logicalDB)
	q07RequireFence(t, logicalFence, logicalDB, logicalSystem)
	q07ServingUnfence(t, r, copyDB)
	q07FencedRefusal(t, logicalFx, logical, life)
	// The positioned revocation is appended by the only authorized image.
	q06Call(t, restoredFx.http, "erin", http.MethodPost, readRevokePath(rg), http.StatusNoContent, "L")
	revokedChain, revokedHead := q07VerifiedChain(t, fx)
	if !reflect.DeepEqual(revokedChain[:len(checkChain)], checkChain) || revokedHead.AuthorityHead != checkAck+1 || revokedHead.ActiveLineage != next.Digest() {
		t.Fatalf("Q-07 revocation did not advance the AC head by exactly one: head=%d checkpoint=%d", revokedHead.AuthorityHead, checkAck)
	}
	var revocations int
	for _, rec := range revokedChain[len(checkChain):] {
		if !rec.Kind.IsAuthority() {
			continue
		}
		var transition authority.TransitionPayload
		revocations++
		if rec.Kind != authority.KindRevoke || rec.Position != checkAck+1 || json.Unmarshal(rec.Payload, &transition) != nil || transition.Kind != "revoke" || transition.GrantTable != "synthetic_read_grants" || transition.GrantID != rg.ID {
			t.Fatalf("Q-07 positioned revocation mismatch at position=%d kind=%s", rec.Position, rec.Kind)
		}
	}
	if revocations != 1 {
		t.Fatalf("Q-07 positioned revocation count=%d want=1", revocations)
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != checkAck+1 || ca != checkAck+1 {
		t.Fatalf("Q-07 restored image did not acknowledge its own revocation: position=%d acked=%d", cp, ca)
	}
	// D-12 on the serving instance at head N+1 (gate open): a cursor minted
	// at N is refused structurally before the key. The L grant is revoked,
	// so its reads stop earlier still; the A grant isolates the D-12 stage.
	q07OpenRefusal(t, restoredFx, restored, audit, restoredAudit, "previous-head-cursor", q07StagePreKey)
	q07OpenRefusal(t, restoredFx, restored, audit, originalAudit, "previous-head-cursor", q07StagePreKey)
	// The fence swaps back: the logical image's connectivity is restored
	// for the closed matrix. Nothing was destroyed, so its pools
	// re-establish and the exact store instance calibrated above — with its
	// stage counters — is the instance that now refuses. The copy remains
	// the one serving-capable side (open at N+1, idle — the accepted Q-06
	// one-open/one-closed shape); every closed-matrix request is served by
	// the logically restored image, whose gate is closed.
	q07ServingUnfence(t, r, logicalDB)
	if logicalFx.readStore != logicalStore {
		t.Fatal("Q-07 closed matrix is not served by the exact calibrated logical store instance")
	}
	// F. Closed matrix on the logically restored image — the supported
	// restore the Q-07 clauses qualify on: copy acked N, AC head N+1
	// (CLOSED_CONFLICT, C2). Restored-minted, logical-minted,
	// original-process and malformed L/A cursor inputs, plus cursor-less
	// first pages, are refused by the gate with the exact sanitized 503
	// (no-store), +1 durable local unknown on the logical copy, zero allow
	// — and the cursor decoder is never entered on the store that serves
	// that image.
	if state := q07GateState(t, logicalFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 logically restored image state=%s want CLOSED_CONFLICT after the revocation", state)
	}
	if cp, ca := drillMarkers(t, logicalFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 logically restored markers are not the checkpoint: position=%d acked=%d checkpoint=%d/%d", cp, ca, checkPos, checkAck)
	}
	if cd, cr := drillCopyMarkers(t, logicalFx); !bytes.Equal(cd, checkDigest) || !bytes.Equal(cr, checkRoot) {
		t.Fatal("Q-07 logically restored acknowledged digest or completion root is not the checkpoint")
	}
	if chain, head := q07VerifiedChain(t, logicalFx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the logical closed-copy phase: head=%d", head.AuthorityHead)
	}
	logicalClosed := []struct {
		surface pp10Surface
	}{
		{life}, {audit},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=" + restoredLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + restoredAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=" + logicalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + logicalAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=" + originalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + originalAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=corrupted", Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=corrupted", Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
	}
	for _, item := range logicalClosed {
		m := logical.mark()
		q07ClosedRefusal(t, logicalFx, logical, item.surface, records.GateClosedConflict)
		if got := logical.since(m); len(got.gate) != 1 {
			t.Fatalf("Q-07 %s logical closed refusal gate observations=%d want=1", item.surface.ID, len(got.gate))
		}
	}
	if cp, ca := drillMarkers(t, logicalFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 logical copy markers changed across closed refusals: position=%d acked=%d", cp, ca)
	}
	if chain, head := q07VerifiedChain(t, logicalFx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the logical closed refusals: head=%d", head.AuthorityHead)
	}
	// The retired original still discloses nothing and creates no allow
	// while the logically restored copy refuses.
	q07ExcludedSource(t, fx, source, audit)
	q07ExcludedSource(t, fx, source, pp10Surface{ID: "L", Path: life.Path + "&cursor=" + logicalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action})
	if state := q07GateState(t, logicalFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 final logically restored readiness=%s want CLOSED_CONFLICT", state)
	}
	// Release the logical copy before the retained physical rollback
	// replaces the pgB data directory with the checkpoint snapshot (which
	// contains no charter_q07l database and predates every serving fence:
	// the rolled-back copy's catalog accepts connections again, so the
	// restored stack's surviving pools re-establish on it).
	lineageDrillCloseCopy(logicalFx)
	// G. The accepted data-directory rollback of the same checkpoint, kept
	// as separate retained evidence: the restored image returns to the
	// checkpoint — copy acked N, AC head N+1 — the Q-06 closure, on the
	// image and store that minted the restored cursors.
	drillSignal(t, r, "q07r-rollback", "")
	drillWait(t, r, "q07r-rollback")
	if state := q07GateState(t, restoredFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 restored image not closed after the rollback: %s", state)
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 closed copy markers are not the checkpoint: position=%d acked=%d checkpoint=%d/%d", cp, ca, checkPos, checkAck)
	}
	if cd, cr := drillCopyMarkers(t, restoredFx); !bytes.Equal(cd, checkDigest) || !bytes.Equal(cr, checkRoot) {
		t.Fatal("Q-07 closed copy acknowledged digest or completion root is not the checkpoint")
	}
	if chain, head := q07VerifiedChain(t, fx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the closed-copy phase: head=%d", head.AuthorityHead)
	}
	if _, system := q07RequireCopyBinding(t, restoredFx, sourceDB, sourceSystem); system != copySystem || copySystem != targetImage || restoredFx.readStore != restoredStore {
		t.Fatal("Q-07 closed copy is not the same image, custody target and serving store that minted the restored cursors")
	}

	// Closed matrix on the rolled-back image (retained): restored-minted,
	// original-process and malformed cursor inputs, plus cursor-less first
	// pages, are each refused by the gate (C2: copy behind the acknowledged
	// history) with the exact sanitized 503, +1 local unknown, zero allow —
	// and the cursor decoder is never entered on the serving store.
	closed := []struct {
		surface pp10Surface
	}{
		{life}, {audit},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=" + restoredLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + restoredAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=" + originalLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=" + originalAudit, Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
		{pp10Surface{ID: "L", Path: life.Path + "&cursor=corrupted", Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action}},
		{pp10Surface{ID: "A", Path: audit.Path + "&cursor=corrupted", Grant: audit.Grant, AuditTable: audit.AuditTable, Action: audit.Action}},
	}
	for _, item := range closed {
		m := restored.mark()
		q07ClosedRefusal(t, restoredFx, restored, item.surface, records.GateClosedConflict)
		if got := restored.since(m); len(got.gate) != 1 {
			t.Fatalf("Q-07 %s closed refusal gate observations=%d want=1", item.surface.ID, len(got.gate))
		}
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 copy markers changed across closed refusals: position=%d acked=%d", cp, ca)
	}
	if chain, head := q07VerifiedChain(t, fx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the closed refusals: head=%d", head.AuthorityHead)
	}
	// The retired original still discloses nothing and creates no allow.
	q07ExcludedSource(t, fx, source, audit)
	q07ExcludedSource(t, fx, source, pp10Surface{ID: "L", Path: life.Path + "&cursor=" + restoredLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action})
	if state := q07GateState(t, restoredFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 final restored readiness=%s want CLOSED_CONFLICT", state)
	}
	t.Logf("Q07_LINEAGE source=%s/%s copy=%s/%s logical=%s/%s archive_head=%d grant_head=%d checkpoint=%d revocation_head=%d slot=%d custody=0600-outside-stores drain_prepared=%d drain_remaining=%d serving_fences=copy(terminated=%d,remaining=%d,reconnect=%s)+logical(terminated=%d,remaining=%d,reconnect=%s)",
		sourceDB, sourceSystem, copyDB, copySystem, logicalDB, logicalSystem, archiveAck, grantedHead.AuthorityHead, checkAck, revokedHead.AuthorityHead, revokedHead.SlotHead, proof.PreparedRemaining, proof.RemainingBackends,
		copyFence.Terminated, copyFence.RemainingBackends, copyFence.ReconnectSQLState, logicalFence.Terminated, logicalFence.RemainingBackends, logicalFence.ReconnectSQLState)
	return "lineage custody: original lineage alone served on pgA (mint/use L/A) and was archived; guarded handoff to a fresh custody-file lineage targeting pgB (fence observed on the original: sanitized 503, +1 unknown, 0 allow; grant withheld until the positive drain barrier; original refused by the AC and excluded at the engine); restored lineage alone served on pgB (mint/use L/A); calibration on that instance: previous-head and malformed cursors refused structurally before the key, altered current cursors consulted the key; checkpoint N/N with the supported logical restore of the checkpoint (strict pg_dump/pg_restore into a fresh database on the same bound pgB image, same lineage client and custody) and positively alternating per-database serving capability: the copy's database fenced (no connections accepted, exact sessions terminated, serving-credential reconnect refused 55000; the fenced copy failed closed with no disclosure, no challenge, no gate evaluation) while the logically restored image was bound, verified open at N (exact markers, digest/root, signed chain) and calibrated on that exact store (mint/use L/A, pre-key and key-consultation controls); the fence swapped so the copy alone was serving-capable for the positioned revocation N+1, then swapped back for the closed matrix — at most one serving-capable database at every step (D-14: no independent-copy credential reuse, no silent lineage rebinding); closed matrix on the logically restored copy (acked N vs AC N+1, CLOSED_CONFLICT) refused restored-minted, logical-minted, original-process and malformed L/A cursors and cursor-less pages with exact sanitized 503, +1 unknown, 0 allow, cursor decoder never entered (no structural or key stage) after an observed gate refusal on the same calibrated store instance; the accepted data-directory rollback of the same checkpoint was then retained as separate evidence (same image, custody target and serving store that minted the restored cursors, rolled back to N/N) with the same closed matrix and the same decoder-never-entered reading"
}
