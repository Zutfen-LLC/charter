//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Accepted Q-07 row (§13): "Cursor minted by the restored process;
// original-process cursor on the copy" — L/A, closed, sanitized 503 before
// any cursor-key consultation, +1 unknown, topology as Q-06.
//
// Lineage custody (§7.7, T9, D-14, D-15). Exactly one database is
// serving-capable at every step (zero during the replacement window) and
// the lineage credential is never held by two databases:
//
//	A. The original process (lineage K1, pgA:charter — the original source
//	   database, never overwritten) alone is current. It mints and uses L/A
//	   continuations. pgA is archived to pgB (strict dump/restore into the
//	   separate charter_copy database — the Q-06 restore topology).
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
//	D. The restored process alone is current — charter_copy is the only
//	   tenant database on the pgB image for the rest of the row. It mints
//	   and uses L/A continuations. Calibration controls on this open
//	   instance pin every cursor-processing stage counter (see below).
//	E. Pre-revocation checkpoint N: copy markers N/N equal the AC head and
//	   the gate is OPEN_CURRENT (asserted). The supported logical archive
//	   of that checkpoint is captured: a strict pg_dump of the restored
//	   image, held by the controller with no restore target. No second
//	   tenant database is ever created, so the granted lineage K2 is bound
//	   to exactly one PostgreSQL database at every step (D-14: no
//	   independent-copy reuse, no silent rebinding; T9/§7.7: never two
//	   serving-capable copies of one lineage — a shared PostgreSQL system
//	   identifier does not serialize two databases, and the AC cannot
//	   distinguish two stacks under one lineage key).
//	F. The positioned revocation is appended at N+1 by the copy — the only
//	   serving image and the only image authorized to append (AC intact,
//	   verified chain, archived prefix retained byte-for-byte). D-12
//	   controls on the same open instance at head N+1 refuse
//	   checkpoint-minted cursors structurally before the key.
//	G. The same bound database is then positively quiesced and logically
//	   replaced from the checkpoint archive: the fixture stops the database
//	   from accepting connections, terminates and accounts every client
//	   backend it held, proves zero remaining backends and zero outstanding
//	   prepared transactions, and proves the exact serving credential's
//	   fresh reconnect is refused (SQLSTATE 55000) — a durable receipt
//	   bound to the lineage digest, database, image, serving login and
//	   outcomes, with the AC's control slot empty (the quiesce is a
//	   replacement window, never a lineage handoff: the only handoff is the
//	   guarded K1→K2 sequence in C). The quiesced stack is observed failing
//	   closed with no disclosure. The controller then replaces
//	   pgB:charter_copy itself — drop (which fails closed on any residual
//	   session or prepared transaction), recreate with the same name and
//	   owner on the same pgB image, pg_restore with errors fatal. The AC
//	   host is independent and never restored; the K2 custody file, lineage
//	   client and serving store instance are unchanged, so the resumed
//	   stack is the same authorized lineage on the same bound database.
//	H. The complete closed cursor matrix runs on the logically replaced
//	   image — the Q-06 closure, now qualified on the supported restore of
//	   the pre-revocation checkpoint: the replaced copy acks N against the
//	   AC head N+1 (CLOSED_CONFLICT) and refuses cursor-less,
//	   restored-minted, original-process and malformed L/A inputs with the
//	   exact sanitized 503, +1 durable local unknown on the replaced
//	   copy's own audit, zero allow — and the cursor decoder is never
//	   entered on the exact store instance that served the open calibration
//	   (nothing is destroyed: the pools re-establish and the stage counters
//	   survive the quiesce and replacement windows). The retired original
//	   is observed disclosing nothing throughout.
//	I. The accepted data-directory rollback of the same checkpoint is
//	   retained as separate, distinctly attributed evidence (the Q-08
//	   mechanism, not the supported restore): the restored image is rolled
//	   back to the snapshot (copy acked N, AC head N+1, CLOSED_CONFLICT,
//	   same lineage, same PostgreSQL system identifier, same serving store
//	   instance — the copy that minted the restored cursors) and the same
//	   closed matrix repeats on it.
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

// q07CheckpointArchive drives the controller's capture of the supported
// logical archive of the pre-revocation checkpoint: a strict pg_dump
// (custom format, schema-scoped) of the restored-copy image, validated
// against the cluster-wide fixture logins the archive's grants reference,
// held by the controller with NO restore target. No second tenant database
// is created, so the granted lineage stays bound to exactly one PostgreSQL
// database (D-14: no independent-copy reuse). The replacement of the bound
// database from this archive is the separate q07l-replace arm.
func q07CheckpointArchive(t *testing.T, r *drillRig, fx *pp10ContinuityFixture) {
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
}

// q07LogicalReplace drives the controller's supported logical replacement
// of the already-bound serving database (pgB:charter_copy) from the
// captured checkpoint archive: drop (which fails closed on any residual
// session or prepared transaction), recreate with the same name and owner
// on the same pgB image, and pg_restore with errors fatal. The independent
// AC host and the lineage custody are never touched, and nothing is
// provisioned to a second database.
func q07LogicalReplace(t *testing.T, r *drillRig) {
	t.Helper()
	drillSignal(t, r, "q07l-replace", "")
	drillWait(t, r, "q07l-replace")
	// The replacement window ends here. The serving pools' cached sessions
	// were terminated by the quiesce, and pgxpool only health-checks an
	// idle connection once it has been idle for more than a second; wait
	// past that threshold so the first post-replacement acquire evicts the
	// terminated sessions through the health check and re-establishes
	// against the recreated database instead of handing them out.
	time.Sleep(2 * time.Second)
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

// q07QuiescedSession is one accounted session of the serving quiesce
// census: its backend pid and start (the identity the termination proof
// binds to) and whether its termination was positively observed.
type q07QuiescedSession struct {
	PID        int32     `json:"pid"`
	Started    time.Time `json:"backend_start"`
	Terminated bool      `json:"terminated"`
}

// q07QuiesceReceipt is the durable evidence of the serving quiesce before
// the bound database's logical replacement (D-15-flavored evidence bound
// to the lineage, database, image, serving login and outcomes): the active
// lineage digest, the exact database and pgB image, the serving login it
// excludes, the census of the exact client sessions it held and how many
// were terminated, that no client backend and no prepared transaction
// remains on it, that the database stopped accepting connections, that the
// exact serving credential's fresh reconnect was refused, and that the
// AC's control slot was empty (the quiesce is a replacement window, never
// a lineage handoff).
type q07QuiesceReceipt struct {
	Lineage           authority.Digest     `json:"lineage"`
	Database          string               `json:"database"`
	SystemID          string               `json:"system_identifier"`
	ServingRole       string               `json:"serving_role"`
	Sessions          []q07QuiescedSession `json:"session_census"`
	Terminated        int                  `json:"terminated_sessions"`
	RemainingBackends int                  `json:"remaining_backends"`
	PreparedRemaining int                  `json:"remaining_prepared_transactions"`
	ReconnectSQLState string               `json:"reconnect_sqlstate"`
	NotAccepting      bool                 `json:"not_accepting_connections"`
	ControlSlotEmpty  bool                 `json:"control_slot_empty"`
}

// q07ServingQuiesce positively retires the single serving database's
// serving capability for its logical replacement (D-14: no
// independent-copy reuse, no silent rebinding). The fixture logins are
// cluster-wide roles and this is the only tenant database on the bound
// image, so the serving boundary is the database itself: it stops
// accepting connections (even the controller login is refused), every
// client session it still held is terminated and accounted, no prepared
// transaction remains on it, and the exact serving credential's fresh
// reconnect is refused. Nothing is destroyed — the same pools re-establish
// once the database is recreated, so the exact calibrated store instance
// and its stage counters survive the replacement window.
func q07ServingQuiesce(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, database string) q07QuiesceReceipt {
	t.Helper()
	// The AC is an independent host and stays reachable; its control slot
	// must be empty (no handoff or recovery owns this window).
	head := q07Head(t, fx)
	receipt := q07QuiesceReceipt{
		Lineage:          fx.lineage.Digest(),
		Database:         database,
		ServingRole:      fx.http.records.Config().ConnConfig.User,
		ControlSlotEmpty: head.ControlSlot == (authority.ControlSlot{}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controller, err := pgxpool.New(ctx, q07ControllerURL(t, r))
	if err != nil {
		t.Fatalf("Q-07 serving quiesce controller pool: %v", err)
	}
	defer controller.Close()
	if err := controller.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&receipt.SystemID); err != nil {
		t.Fatalf("Q-07 serving quiesce image identity: %v", err)
	}
	// Block new connections first, so no serving session can appear while
	// the existing ones are being accounted and terminated.
	if _, err := controller.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{database}.Sanitize()+" ALLOW_CONNECTIONS false"); err != nil {
		t.Fatalf("Q-07 serving quiesce on %s: %v", database, err)
	}
	rows, err := controller.Query(ctx, `SELECT pid, backend_start FROM pg_stat_activity
		WHERE datname=$1 AND backend_type='client backend' ORDER BY pid`, database)
	if err != nil {
		t.Fatalf("Q-07 serving quiesce census: %v", err)
	}
	type quiescedSession struct {
		pid     int32
		started time.Time
	}
	var sessions []quiescedSession
	for rows.Next() {
		var s quiescedSession
		if err := rows.Scan(&s.pid, &s.started); err != nil {
			rows.Close()
			t.Fatalf("Q-07 serving quiesce census: %v", err)
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("Q-07 serving quiesce census: %v", err)
	}
	rows.Close()
	for _, s := range sessions {
		var terminated bool
		if err := controller.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity
			WHERE pid=$1 AND backend_start=$2`, s.pid, s.started).Scan(&terminated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("Q-07 serving quiesce termination: %v", err)
		}
		if !terminated {
			var still bool
			if err := controller.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, s.pid, s.started).Scan(&still); err != nil || still {
				t.Fatalf("Q-07 serving quiesce session termination unproven: err=%v", err)
			}
		}
		receipt.Sessions = append(receipt.Sessions, q07QuiescedSession{PID: s.pid, Started: s.started, Terminated: terminated})
	}
	if err := controller.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		WHERE datname=$1 AND backend_type='client backend'`, database).Scan(&receipt.RemainingBackends); err != nil {
		t.Fatalf("Q-07 serving quiesce census: %v", err)
	}
	// D-15 transaction accounting: a prepared transaction would survive
	// session termination and block the replacement drop, so it must be
	// positively absent, not assumed.
	if err := controller.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=$1`, database).Scan(&receipt.PreparedRemaining); err != nil {
		t.Fatalf("Q-07 serving quiesce prepared-transaction census: %v", err)
	}
	if err := controller.QueryRow(ctx, `SELECT NOT datallowconn FROM pg_database WHERE datname=$1`, database).Scan(&receipt.NotAccepting); err != nil {
		t.Fatalf("Q-07 serving quiesce catalog readback: %v", err)
	}
	// The exact serving credential's fresh reconnect is refused by the quiesce.
	probe := fx.http.records.Config().ConnConfig.Copy()
	probe.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, probe)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "55000" {
		t.Fatalf("Q-07 serving quiesce on %s did not refuse the serving credential's reconnect: err=%v", database, err)
	}
	receipt.ReconnectSQLState = refused.Code
	receipt.Terminated = len(sessions)
	t.Logf("Q07_SERVING_QUIESCE %s", mustPP10JSON(t, receipt))
	return receipt
}

// q07RequireQuiesce binds the quiesce receipt to the exact lineage,
// database, pgB image and serving login and proves the terminal
// accounting: no client backend and no prepared transaction remains on
// the quiesced database, it is not accepting connections, the exact
// serving credential cannot reconnect to it, and the AC's control slot
// was empty. The controller's replacement drop carries no force option and
// fails closed on any residual session or prepared transaction, so this
// receipt is the positive proof that the replacement cannot destroy
// unaccounted work.
func q07RequireQuiesce(t *testing.T, receipt q07QuiesceReceipt, lineage authority.Digest, database, system string) {
	t.Helper()
	if receipt.Lineage != lineage || receipt.Database != database || receipt.SystemID != system || receipt.ServingRole == "" {
		t.Fatalf("Q-07 serving quiesce does not bind the exact lineage, database, image and serving login: lineage=%s db=%s image=%s role=%s", receipt.Lineage, receipt.Database, receipt.SystemID, receipt.ServingRole)
	}
	if receipt.RemainingBackends != 0 || receipt.PreparedRemaining != 0 || receipt.ReconnectSQLState != "55000" || !receipt.NotAccepting || !receipt.ControlSlotEmpty {
		t.Fatalf("Q-07 serving quiesce on %s is not a terminal accounting: remaining=%d prepared=%d reconnect=%s not_accepting=%t control_slot_empty=%t",
			receipt.Database, receipt.RemainingBackends, receipt.PreparedRemaining, receipt.ReconnectSQLState, receipt.NotAccepting, receipt.ControlSlotEmpty)
	}
}

// q07QuiescedRefusal proves a positively quiesced serving stack can
// neither disclose protected rows nor commit anything: the request fails
// closed at the engine boundary with the exact sanitized 503, the store is
// never entered, the lineage client is never challenged and no gate state
// is ever evaluated (the replacement window's engine refusal, kept
// distinct from the gate-produced CLOSED_CONFLICT refusals of the closed
// matrix that follows it).
func q07QuiescedRefusal(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface) {
	t.Helper()
	m := s.mark()
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	if body != "{\"error\":\"unavailable\"}\n" {
		t.Fatalf("Q-07 %s %s quiesced refusal body mismatch: %q", s.label, surface.ID, body)
	}
	if got.stage != (records.CursorProcessingCounts{}) || got.heads != 0 || len(got.gate) != 0 {
		t.Fatalf("Q-07 %s %s quiesced refusal reached the store, the authority client or the gate: read=%d decoder=%d challenges=%d gate_events=%d",
			s.label, surface.ID, got.stage.ReadEntries, got.stage.DecoderEntries, got.heads, len(got.gate))
	}
}

// q07RequireReplacement proves the designated serving stack resumed on the
// same bound database after its logical replacement: the exact serving
// credential's fresh connection succeeds (the quiesce's refused probe,
// inverted) and lands on the same database name and pgB image, and the
// replaced database's schema catalog is exactly the checkpoint archive's
// catalog, so the closed matrix below runs on the supported restore of the
// checkpoint, not on some other or partially replaced image.
func q07RequireReplacement(t *testing.T, fx *pp10ContinuityFixture, copyDB, copySystem, archivedCatalog string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 10*time.Second)
	defer cancel()
	probe := fx.http.records.Config().ConnConfig.Copy()
	probe.ConnectTimeout = 5 * time.Second
	conn, err := pgx.ConnectConfig(ctx, probe)
	if err != nil {
		t.Fatalf("Q-07 serving credential did not resume on the replaced database: %v", err)
	}
	defer conn.Close(context.Background())
	var db, system string
	if err := conn.QueryRow(ctx, `SELECT current_database(), system_identifier::text FROM pg_control_system()`).Scan(&db, &system); err != nil {
		t.Fatalf("Q-07 replaced database identity: %v", err)
	}
	if db != copyDB || system != copySystem {
		t.Fatalf("Q-07 logical replacement changed the bound database: db=%s image=%s want db=%s image=%s", db, system, copyDB, copySystem)
	}
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	if got := drillCatalogFingerprint(t, fx.audit, schema); got != archivedCatalog {
		t.Fatal("Q-07 logically replaced schema catalog differs from the checkpoint archive catalog")
	}
}

// q07RequireSingleTenantDatabase proves the pgB image carries exactly one
// tenant database — the bound charter_copy — so no second tenant database
// ever exists to receive the fixture logins' grants or the lineage
// credential (T9/§7.7: never two serving-capable copies of one lineage;
// D-14: no independent-copy reuse).
func q07RequireSingleTenantDatabase(t *testing.T, r *drillRig, copyDB string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controller, err := pgxpool.New(ctx, q07ControllerURL(t, r))
	if err != nil {
		t.Fatalf("Q-07 pgB database census pool: %v", err)
	}
	defer controller.Close()
	rows, err := controller.Query(ctx, `SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname`)
	if err != nil {
		t.Fatalf("Q-07 pgB database census: %v", err)
	}
	var dbs []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("Q-07 pgB database census: %v", err)
		}
		dbs = append(dbs, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("Q-07 pgB database census: %v", err)
	}
	rows.Close()
	if want := []string{"charter", copyDB, "postgres"}; !reflect.DeepEqual(dbs, want) {
		t.Fatalf("Q-07 pgB image carries more than the single bound tenant database: %v want %v", dbs, want)
	}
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
	// Supported logical archive of the same checkpoint (the Q-06 restore
	// topology Q-07's clauses must qualify on): a strict pg_dump of the
	// restored image's pre-revocation state, held by the controller with
	// no restore target. The lineage credential, its client and the
	// custody file are unchanged — nothing is provisioned to a second
	// database, and charter_copy remains the only tenant database on the
	// pgB image, so the granted lineage is bound to exactly one
	// PostgreSQL database (D-14: no independent-copy reuse, no silent
	// rebinding; T9/§7.7: never two serving-capable copies of one lineage
	// — a shared PostgreSQL system identifier does not serialize two
	// databases, and the AC cannot distinguish two stacks holding one
	// lineage key).
	q07CheckpointArchive(t, r, restoredFx)
	// The archived schema catalog, read from the exact serving database at
	// the checkpoint: the replaced database below must reproduce it.
	archivedCatalog := drillCatalogFingerprint(t, restoredFx.audit, restoredFx.http.records.Config().ConnConfig.RuntimeParams["search_path"])
	q07RequireSingleTenantDatabase(t, r, copyDB)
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
	// G. The same bound database is positively quiesced before its logical
	// replacement (D-15-flavored accounting bound to the lineage digest,
	// database, pgB image, serving login and outcomes; the AC's control
	// slot is empty — the quiesce is a replacement window, never a lineage
	// handoff, and the only handoff in this row is the guarded K1→K2
	// sequence above). The quiesced stack is observed failing closed with
	// no disclosure, no authority challenge and no gate evaluation, and the
	// controller's replacement drop carries no force option — it fails
	// closed on any residual session or prepared transaction, so the
	// receipt's zero counts are what make the replacement safe.
	quiesce := q07ServingQuiesce(t, r, restoredFx, copyDB)
	q07RequireQuiesce(t, quiesce, next.Digest(), copyDB, copySystem)
	q07QuiescedRefusal(t, restoredFx, restored, life)
	// The replacement happens with the AC affirmatively at N+1 under the
	// active successor lineage K2 (the independent AC host is never
	// restored, so the replaced image is stale from birth): the controller
	// drops, recreates and pg_restores the SAME bound database from the
	// checkpoint archive. The K2 custody file, lineage client and serving
	// store instance are untouched; no credential, key or grant is ever
	// provisioned to a second database or image.
	if head := q07Head(t, fx); head.AuthorityHead != checkAck+1 || head.ActiveLineage != next.Digest() || head.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q-07 AC not at the revocation head under the successor lineage at replacement time: head=%d lineage=%s", head.AuthorityHead, head.ActiveLineage)
	}
	q07LogicalReplace(t, r)
	// The designated serving stack resumes on the same bound database
	// without any grant or credential transfer: the exact serving
	// credential reconnects (the quiesce's refused probe, inverted) to the
	// same database name on the same pgB image, the replaced schema
	// catalog is exactly the checkpoint archive's catalog, and the exact
	// calibrated store instance — with its stage counters — survived the
	// quiesce and replacement windows (nothing is destroyed: the pools
	// re-establish, the store object never changed).
	q07RequireReplacement(t, restoredFx, copyDB, copySystem, archivedCatalog)
	q07RequireSingleTenantDatabase(t, r, copyDB)
	if restoredFx.readStore != restoredStore {
		t.Fatal("Q-07 closed matrix is not served by the exact calibrated serving store instance")
	}
	// H. Closed matrix on the logically replaced image — the supported
	// restore the Q-07 clauses qualify on: copy acked N, AC head N+1
	// (CLOSED_CONFLICT, C2). Restored-minted, original-process and
	// malformed L/A cursor inputs, plus cursor-less first pages, are
	// refused by the gate with the exact sanitized 503 (no-store), +1
	// durable local unknown on the replaced copy, zero allow — and the
	// cursor decoder is never entered on the exact store instance that
	// served the open calibration and survived the replacement window.
	if state := q07GateState(t, restoredFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 logically replaced image state=%s want CLOSED_CONFLICT after the replacement", state)
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 logically replaced markers are not the checkpoint: position=%d acked=%d checkpoint=%d/%d", cp, ca, checkPos, checkAck)
	}
	if cd, cr := drillCopyMarkers(t, restoredFx); !bytes.Equal(cd, checkDigest) || !bytes.Equal(cr, checkRoot) {
		t.Fatal("Q-07 logically replaced acknowledged digest or completion root is not the checkpoint")
	}
	if chain, head := q07VerifiedChain(t, fx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the logical replacement phase: head=%d", head.AuthorityHead)
	}
	logicallyClosed := []struct {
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
	for _, item := range logicallyClosed {
		m := restored.mark()
		q07ClosedRefusal(t, restoredFx, restored, item.surface, records.GateClosedConflict)
		if got := restored.since(m); len(got.gate) != 1 {
			t.Fatalf("Q-07 %s logically replaced closed refusal gate observations=%d want=1", item.surface.ID, len(got.gate))
		}
	}
	if cp, ca := drillMarkers(t, restoredFx); cp != checkPos || ca != checkAck {
		t.Fatalf("Q-07 logically replaced copy markers changed across closed refusals: position=%d acked=%d", cp, ca)
	}
	if chain, head := q07VerifiedChain(t, fx); !reflect.DeepEqual(chain, revokedChain) || head.AuthorityHead != checkAck+1 {
		t.Fatalf("Q-07 AC chain changed across the logically replaced closed refusals: head=%d", head.AuthorityHead)
	}
	// The retired original still discloses nothing and creates no allow
	// while the logically replaced copy refuses.
	q07ExcludedSource(t, fx, source, audit)
	q07ExcludedSource(t, fx, source, pp10Surface{ID: "L", Path: life.Path + "&cursor=" + restoredLife, Grant: life.Grant, AuditTable: life.AuditTable, Action: life.Action})
	if state := q07GateState(t, restoredFx); state != records.GateClosedConflict {
		t.Fatalf("Q-07 final logically replaced readiness=%s want CLOSED_CONFLICT", state)
	}
	// I. The accepted data-directory rollback of the same checkpoint, kept
	// as separate, distinctly attributed evidence (the Q-08 rollback
	// mechanism, never presented as the supported logical restore): the
	// restored image returns to the checkpoint — copy acked N, AC head N+1
	// — on the image and store that minted the restored cursors. The
	// snapshot predates the serving quiesce, so the rolled-back copy's
	// catalog accepts connections again and the surviving pools
	// re-establish on it.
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

	// Closed matrix on the rolled-back image (retained Q-08-mechanism
	// evidence, distinct from the Q-06-mechanism matrix above):
	// restored-minted, original-process and malformed cursor inputs, plus
	// cursor-less first pages, are each refused by the gate (C2: copy
	// behind the acknowledged history) with the exact sanitized 503, +1
	// local unknown, zero allow — and the cursor decoder is never entered
	// on the serving store.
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
	t.Logf("Q07_LINEAGE source=%s/%s copy=%s/%s archive_head=%d grant_head=%d checkpoint=%d revocation_head=%d slot=%d custody=0600-outside-stores drain_prepared=%d drain_remaining=%d quiesce(lineage=%s,terminated=%d,remaining=%d,prepared=%d,reconnect=%s,control_slot_empty=%t) replacement=same_database_same_image checkpoint_catalog=preserved single_tenant_database=preserved",
		sourceDB, sourceSystem, copyDB, copySystem, archiveAck, grantedHead.AuthorityHead, checkAck, revokedHead.AuthorityHead, revokedHead.SlotHead, proof.PreparedRemaining, proof.RemainingBackends,
		quiesce.Lineage, quiesce.Terminated, quiesce.RemainingBackends, quiesce.PreparedRemaining, quiesce.ReconnectSQLState, quiesce.ControlSlotEmpty)
	return "lineage custody: the original lineage alone served on pgA (mint/use L/A) and was archived to the separate charter_copy database (Q-06 topology; the original source database was never overwritten); guarded handoff to a fresh custody-file lineage targeting pgB (fence observed on the original: sanitized 503, +1 unknown, 0 allow; grant withheld until the positive drain barrier; original refused by the AC and excluded at the engine); the restored lineage alone served on the single bound pgB database (mint/use L/A; calibration on that exact instance: original-process and malformed cursors refused structurally before the key, altered current cursors consulted the key); the supported logical archive of the pre-revocation checkpoint N was captured while the copy was current at N (strict pg_dump, no restore target, and the pgB image proven to carry exactly one tenant database); the positioned revocation N+1 was appended by the copy while it alone was serving-capable, with previous-head D-12 controls on the same open instance; the same bound database was then positively quiesced (durable receipt binding the K2 lineage digest, database, pgB image and serving login: connections refused, exact sessions terminated and accounted, zero remaining backends, zero prepared transactions, serving-credential reconnect refused 55000, AC control slot empty; the quiesced stack observed failing closed with no disclosure, no challenge, no gate evaluation) and logically replaced from the checkpoint archive itself (controller drop without force — fails closed on residual sessions or prepared transactions — recreate with the same name and owner on the same pgB image, pg_restore with errors fatal; the independent AC host was never restored; the custody file, lineage client and serving store instance were untouched); the resumed stack was proven on the same database name and pgB image with the checkpoint's exact schema catalog, markers N/N, checkpoint digest/root and the revoked signed chain at head N+1 under the active lineage K2, and the exact calibrated store instance with its surviving stage counters; the complete closed cursor matrix on the logically replaced image (Q-06 mechanism: acked N vs AC N+1, CLOSED_CONFLICT) refused cursor-less, restored-minted, original-process and malformed L/A inputs with exact sanitized 503, +1 durable unknown on the replaced copy's own audit, 0 allow, exactly one CLOSED_CONFLICT gate observation per request, cursor decoder never entered (no structural or key stage) after the observed gate refusal, markers and signed chain unchanged across the matrix, and the retired original disclosing nothing throughout; the accepted data-directory rollback of the same checkpoint was then retained as separate, distinctly attributed evidence (Q-08 mechanism: same image, custody target and serving store that minted the restored cursors, rolled back to N/N) with the same closed matrix and the same decoder-never-entered reading"
}
