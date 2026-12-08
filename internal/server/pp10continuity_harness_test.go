//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// guardedWriterPool provisions the distinct guarded recovery writer login
// in the fixture schema (the migration's group grants apply in-schema).
func guardedWriterPool(t *testing.T, f *membershipHTTP) *pgxpool.Pool {
	t.Helper()
	schema := f.records.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		t.Fatal("fixture schema unavailable")
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	login := "charter_syn_rcv_" + hex.EncodeToString(b[:])
	password := "guard-" + hex.EncodeToString(b[:])
	f.exec(t, "CREATE ROLE "+pgx.Identifier{login}.Sanitize()+" LOGIN PASSWORD '"+password+"'")
	f.exec(t, "GRANT charter_synthetic_recovery TO "+pgx.Identifier{login}.Sanitize())
	f.exec(t, "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+pgx.Identifier{login}.Sanitize())
	u, err := url.Parse(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(login, password)
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	// The guarded writer is harness housekeeping: its sessions carry the
	// charter_test_ prefix so the drain census (whose test-only exclusion
	// covers harness pools) never counts the drainer's own connections.
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_guarded"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// pp10TransportSwitch keeps one authenticated Client while tests change only
// its transport behavior at deterministic barriers.
type pp10TransportSwitch struct {
	mu       sync.RWMutex
	delegate http.RoundTripper
}

func (s *pp10TransportSwitch) Use(transport http.RoundTripper) {
	s.mu.Lock()
	s.delegate = transport
	s.mu.Unlock()
}

func (s *pp10TransportSwitch) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.RLock()
	delegate := s.delegate
	s.mu.RUnlock()
	if delegate == nil {
		return nil, errors.New("pp10 transport delegate is nil")
	}
	return delegate.RoundTrip(request)
}

type pp10ContinuityFixture struct {
	http              *membershipHTTP
	serving           *authority.Client
	operator          *authority.Client
	operatorTransport *pp10TransportSwitch
	lineage           *authority.LineageKey
	handoff           *handoff.Service
	pool              interface{ Close() }
	guarded           *pgxpool.Pool
	audit             *pgxpool.Pool
	listener          net.Listener
	acServer          *http.Server
	ac                *authority.Server
	genesis           authority.Genesis
	vk                ed25519.PublicKey
	counts            func() pp10AuditCounts
	// readStore is set only by the drill harness (drillGatedStack) to the
	// exact protected-read store instance its handler serves, so drill rows
	// observe the store that actually executes instead of a second instance.
	readStore *records.SyntheticProtectedReads
}

type pp10AuditCounts struct {
	Inspection    int `json:"synthetic_inspection_audit"`
	Membership    int `json:"synthetic_membership_audit"`
	ReadDecisions int `json:"synthetic_read_decisions"`
	Recovery      int `json:"synthetic_recovery_audit"`
	Allow         int `json:"allow"`
}

func newPP10ContinuityFixture(t *testing.T) *pp10ContinuityFixture {
	t.Helper()
	return newPP10ContinuityFixtureFromReads(t, newReadsHTTP(t))
}

// Organization policy is fixture input, fixed before authority bootstrap. This
// helper does not edit or rebind an already acknowledged authority image.
func newPP10ContinuityFixtureFromReads(t *testing.T, f *membershipHTTP) *pp10ContinuityFixture {
	// Harness pools carry a charter_test_<schema> application name; the
	// drain's idle census excludes them explicitly (production excludes
	// nothing — see recovery.DrainIdleExcludePrefix).
	recovery.DrainIdleExcludePrefix = "charter_test_"
	t.Cleanup(func() { recovery.DrainIdleExcludePrefix = "" })
	t.Helper()
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Provision(dir, "charter74-continuity", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	acServer := &http.Server{Handler: srv.Handler()}
	go func() { _ = acServer.Serve(ln) }()
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := authority.UnixTransport(sock)
	// The operator client routes through a switch so native (non-drill)
	// tests can interpose deterministic transport barriers — the same
	// seam the drill fixture provides. Default behavior is unchanged.
	operatorSwitch := &pp10TransportSwitch{delegate: transport}
	operator := authority.NewClient("http://ac/", genesis.DeploymentID, genesis.GenesisDigest, vk, operatorSwitch).WithOperator(op)
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	serving := authority.NewClient("http://ac/", genesis.DeploymentID, genesis.GenesisDigest, vk, transport).WithLineage(lineage)
	// The guarded writer is a distinct authenticated fixture login (D-8):
	// member of charter_synthetic_recovery only, never of the serving group.
	guarded := guardedWriterPool(t, f)
	handoffService, err := handoff.NewService(operator, guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err := handoffService.Bootstrap(f.ctx, f.e.tenant, lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	gate := records.NewAuthorityGate(serving)
	if err := gate.Startup(f.ctx); err != nil {
		t.Fatalf("authority gate startup: %v", err)
	}
	gated, err := NewSyntheticProtectedReadsGated(f.ctx, f.e.auth.Verifier, f.identity, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("gated composition: %v", err)
	}
	f.h = gated
	ff := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, operatorTransport: operatorSwitch, lineage: lineage, handoff: handoffService, pool: f.records, guarded: guarded, audit: f.e.st.DB, listener: ln, acServer: acServer, ac: srv, genesis: genesis, vk: vk}
	ff.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, f) }
	checkPP10ExpectedHead(t, serving, f.e.tenant)
	return ff
}

func checkPP10ExpectedHead(t *testing.T, serving *authority.Client, tenant string) {
	t.Helper()
	want := os.Getenv("PP10_EXPECT_HEAD")
	if want == "" {
		return
	}
	b, err := hex.DecodeString(want)
	if err != nil || len(b) != sha256.Size {
		t.Fatalf("PP10_EXPECT_HEAD must be a 32-byte hex digest")
	}
	head, err := serving.Head(context.Background(), tenant)
	if err != nil {
		t.Fatalf("pinned AC head unavailable: %v", err)
	}
	if string(head.AuthorityHeadDigest[:]) != string(b) {
		t.Fatalf("PP10_EXPECT_HEAD mismatch: got %s", head.AuthorityHeadDigest.String())
	}
}

func writePP10ContinuityResults(t *testing.T, rows []pp10ContinuityRow) {
	t.Helper()
	path := os.Getenv("PP10_CONTINUITY_RESULTS")
	if path == "" {
		path = "/tmp/pp10continuity-results.json"
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("encode results: %v", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0600); err != nil {
		t.Fatalf("write results: %v", err)
	}
}

// pp10FixtureCounts censuses the audit surfaces for one fixture tenant.
func pp10FixtureCounts(t *testing.T, f *membershipHTTP) pp10AuditCounts {
	t.Helper()
	var c pp10AuditCounts
	q := func(table, predicate string) int {
		var n int
		if err := f.e.st.DB.QueryRow(f.ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1"+predicate, f.e.tenant).Scan(&n); err != nil {
			t.Fatalf("audit census: %v", err)
		}
		return n
	}
	c.Inspection = q("synthetic_inspection_audit", "")
	c.Membership = q("synthetic_membership_audit", "")
	c.ReadDecisions = q("synthetic_read_decisions", "")
	c.Recovery = q("synthetic_recovery_audit", "")
	c.Allow = q("synthetic_membership_audit", " AND outcome='allow'")
	return c
}

// Shared by the native matrix and physical drill, so it must not depend on
// the pp10drill build tag.
func pp10RefusalUnknowns(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	var n int
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, fx.http.e.tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// pp10StaleImageRefusal is the exact refusal the Q-30 historical completion
// readback must produce when its held snapshot cannot prove the current
// acknowledged image (internal/recovery completion_binding.go). The Q-30
// physical row and its native regressions must require this exact refusal;
// nonce, authentication, transport, malformed-response and unrelated
// recovery errors are not stale-image rejection evidence.
const pp10StaleImageRefusal = "historical completion cannot prove current acknowledged image"

// pp10IsStaleImageRefusal reports whether err is exactly the intended
// stale-image refusal. Transport failures, authorization failures, malformed
// responses, wrapped variants and unrelated recovery refusals are rejected.
func pp10IsStaleImageRefusal(err error) bool {
	return err != nil && err.Error() == pp10StaleImageRefusal
}

// pp10RequireStaleImageRefusal fails t unless err is exactly the intended
// stale-image refusal, so arbitrary transport, nonce, authorization,
// malformed-response or unrelated errors cannot satisfy the Q-30
// stale-lookup assertion.
func pp10RequireStaleImageRefusal(t *testing.T, err error, where string) {
	t.Helper()
	if !pp10IsStaleImageRefusal(err) {
		t.Fatalf("%s did not produce the intended stale-image refusal %q: %v", where, pp10StaleImageRefusal, err)
	}
}
