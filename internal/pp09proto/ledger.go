//go:build pp09proto

package pp09proto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Ledger is the v2 logical ledger: authoritative admission membership, both
// identity bindings, immutable publication history, committed event heads,
// expected inventory and reference relationships, held in a fresh
// disposable PostgreSQL database. It cannot authorize effects on its own and
// cannot prove native bytes.
type Ledger struct {
	admin      *pgxpool.Pool
	pool       *pgxpool.Pool
	db         string
	deployment string
	metrics    *Metrics
}

// Reservation statuses: pending (reserved, pre-staging), staged (native
// write observed, pre-commit), committed (logical publication done),
// delivered (effect acknowledged), refused (deterministic refusal),
// ambiguous (interrupted, unresolved).
const (
	resPending   = "pending"
	resStaged    = "staged"
	resCommitted = "committed"
	resDelivered = "delivered"
	resRefused   = "refused"
	resAmbiguous = "ambiguous"
)

// Obligation states: pending (awaiting dispatch), uncertain (receiver
// accepted durably but acknowledgment lost), delivered, resolved.
const (
	obPending   = "pending"
	obUncertain = "uncertain"
	obDelivered = "delivered"
	obResolved  = "resolved"
)

// Hold states: pending (protective, verification incomplete), effective,
// released.
const (
	holdPending   = "pending"
	holdEffective = "effective"
	holdReleased  = "released"
)

const schemaSQL = `
CREATE SCHEMA IF NOT EXISTS v2;
SET search_path TO v2;
CREATE TABLE ledger_meta(
  deployment text PRIMARY KEY,
  authority_epoch bigint NOT NULL,
  owner text NOT NULL,
  continuity_pub text NOT NULL DEFAULT '',
  continuity_frontier bigint NOT NULL DEFAULT 0,
  continuity_chain text NOT NULL DEFAULT ''
);
CREATE TABLE turns(
  tenant text NOT NULL,
  turn text NOT NULL,
  head bigint NOT NULL DEFAULT 0,
  terminal boolean NOT NULL DEFAULT false,
  epoch bigint NOT NULL,
  PRIMARY KEY (tenant, turn)
);
CREATE TABLE reservations(
  op_id uuid PRIMARY KEY,
  request_id text NOT NULL,
  request_digest text NOT NULL,
  tenant text NOT NULL,
  turn text NOT NULL,
  slot text NOT NULL,
  subject_digest text NOT NULL,
  expected_head bigint NOT NULL,
  epoch bigint NOT NULL,
  scope jsonb NOT NULL,
  status text NOT NULL,
  staged_version text NOT NULL DEFAULT '',
  payload_digest text NOT NULL,
  bytes bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX reservations_request ON reservations(request_id);
CREATE UNIQUE INDEX reservations_coordinate ON reservations(tenant, turn, slot) WHERE status <> 'refused';
CREATE TABLE admissions(
  tenant text NOT NULL,
  turn text NOT NULL,
  slot text NOT NULL,
  op_id uuid NOT NULL,
  request_id text NOT NULL,
  request_digest text NOT NULL,
  subject_digest text NOT NULL,
  key text NOT NULL,
  version_id text NOT NULL,
  payload_digest text NOT NULL,
  sequence bigint NOT NULL,
  epoch bigint NOT NULL DEFAULT 1,
  bytes bigint NOT NULL,
  fixture boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant, turn, slot)
);
CREATE UNIQUE INDEX admissions_op ON admissions(op_id);
CREATE UNIQUE INDEX admissions_request ON admissions(request_id);
CREATE TABLE turn_refs(
  tenant text NOT NULL,
  turn text NOT NULL,
  slot text NOT NULL,
  ref_key text NOT NULL,
  ref_version text NOT NULL,
  PRIMARY KEY (tenant, turn, slot, ref_key, ref_version)
);
CREATE TABLE tenant_capacity(
  tenant text PRIMARY KEY,
  admission_limit bigint NOT NULL,
  bytes_limit bigint NOT NULL,
  admissions_used bigint NOT NULL DEFAULT 0,
  bytes_used bigint NOT NULL DEFAULT 0,
  pending_admissions bigint NOT NULL DEFAULT 0,
  pending_bytes bigint NOT NULL DEFAULT 0
);
CREATE TABLE dispatch_obligations(
  op_id uuid PRIMARY KEY,
  journal_seq bigint NOT NULL,
  grant_digest text NOT NULL,
  state text NOT NULL,
  attempts bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE holds(
  tenant text NOT NULL,
  turn text NOT NULL,
  slot text NOT NULL DEFAULT '*',
  epoch bigint NOT NULL,
  state text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant, turn, slot)
);
CREATE TABLE disposal_plans(
  tenant text NOT NULL,
  key text NOT NULL,
  version_id text NOT NULL,
  state text NOT NULL,
  authority text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant, key, version_id)
);
CREATE TABLE export_snapshots(
  snapshot_id text PRIMARY KEY,
  tenant text NOT NULL,
  turn text NOT NULL,
  state text NOT NULL,
  members jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
`

// NewLedger creates a fresh disposable database with the v2 schema.
func NewLedger(ctx context.Context, adminURL, deployment string, m *Metrics) (*Ledger, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	db := "pp09proto_" + hex.EncodeToString(b[:])
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		return nil, err
	}
	if _, err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db); err != nil {
		return nil, fmt.Errorf("pp09proto: drop stale database: %w", err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+db); err != nil {
		return nil, fmt.Errorf("pp09proto: create database: %w", err)
	}
	cfg, err := pgxpool.ParseConfig(databaseURL(adminURL, db))
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "v2"
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		return nil, fmt.Errorf("pp09proto: v2 schema: %w", err)
	}
	l := &Ledger{admin: admin, pool: pool, db: db, deployment: deployment, metrics: m}
	if err := l.InitDeployment(ctx, "owner-a", 1); err != nil {
		return nil, err
	}
	return l, nil
}

// databaseURL rewrites the admin URL's path to target database db.
func databaseURL(adminURL, db string) string {
	u, err := url.Parse(adminURL)
	if err != nil {
		return adminURL
	}
	u.Path = "/" + db
	return u.String()
}

// Close drops the disposable database and releases both pools.
func (l *Ledger) Close(ctx context.Context) error {
	l.pool.Close()
	_, err := l.admin.Exec(ctx, "DROP DATABASE IF EXISTS "+l.db)
	l.admin.Close()
	if err != nil {
		return fmt.Errorf("pp09proto: drop database: %w", err)
	}
	l.metrics.add("ledger_databases_created", 1)
	return nil
}

// DBName is the disposable database name.
func (l *Ledger) DBName() string { return l.db }

// Deployment is the fixed deployment identity.
func (l *Ledger) Deployment() string { return l.deployment }

// Pool exposes the ledger pool for read-only inspection by the reconciler.
func (l *Ledger) Pool() *pgxpool.Pool { return l.pool }

// InitDeployment writes the initial authority epoch.
func (l *Ledger) InitDeployment(ctx context.Context, owner string, epoch int64) error {
	_, err := l.pool.Exec(ctx, `INSERT INTO ledger_meta(deployment, authority_epoch, owner) VALUES($1,$2,$3) ON CONFLICT (deployment) DO NOTHING`, l.deployment, epoch, owner)
	return err
}

// ContinuityBinding is the deployment's durable binding of the independent
// continuity authority (round-3 §3): the authority's public verification
// key (identity), the highest acknowledged frontier sequence and its chain
// digest. The binding lives in the ordinary ledger domain — the journal
// cannot vouch for its own currency — and survives ledger restores as part
// of the logical state (the common-mode joint-restore limitation is
// explicitly disclosed, not solved here).
type ContinuityBindingRow struct {
	Pub      string
	Frontier int64
	Chain    string
	Bound    bool
}

// ContinuityBinding loads the deployment's continuity binding.
func (l *Ledger) ContinuityBinding(ctx context.Context) (*ContinuityBindingRow, error) {
	var pub, chain string
	var frontier int64
	err := l.pool.QueryRow(ctx, `SELECT continuity_pub, continuity_frontier, continuity_chain FROM ledger_meta WHERE deployment=$1`, l.deployment).
		Scan(&pub, &frontier, &chain)
	if errors.Is(err, pgx.ErrNoRows) {
		return &ContinuityBindingRow{Bound: false}, nil
	}
	if err != nil {
		return nil, err
	}
	return &ContinuityBindingRow{Pub: pub, Frontier: frontier, Chain: chain, Bound: frontier > 0 || pub != ""}, nil
}

// BindContinuity establishes the deployment's continuity binding at
// explicit initialization (round-3 §3): the authority identity and the
// genesis frontier are written once and immutably — rebinding a bound
// deployment refuses.
func (l *Ledger) BindContinuity(ctx context.Context, pub string, frontier int64, chain string) error {
	if pub == "" || frontier <= 0 {
		return errors.New("pp09proto: continuity binding requires an authority identity and a non-empty genesis frontier")
	}
	tag, err := l.pool.Exec(ctx, `UPDATE ledger_meta SET continuity_pub=$2, continuity_frontier=$3, continuity_chain=$4 WHERE deployment=$1 AND continuity_pub='' AND continuity_frontier=0`, l.deployment, pub, frontier, chain)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: deployment already bound to a continuity authority (explicit initialization is once-only)")
	}
	return nil
}

// AdvanceContinuityFrontier raises the deployment's acknowledged frontier
// (a lower bound on the true journal frontier, updated only through
// verified append readback; monotonic — never lowered).
func (l *Ledger) AdvanceContinuityFrontier(ctx context.Context, frontier int64, chain string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE ledger_meta SET continuity_frontier=$2, continuity_chain=$3 WHERE deployment=$1 AND continuity_frontier<=$2 AND continuity_pub<>''`, l.deployment, frontier, chain)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: continuity frontier not advanced (deployment unbound or frontier regression refused)")
	}
	return nil
}

// CurrentEpoch returns the authority epoch and owner.
func (l *Ledger) CurrentEpoch(ctx context.Context) (int64, string, error) {
	var epoch int64
	var owner string
	err := l.pool.QueryRow(ctx, `SELECT authority_epoch, owner FROM ledger_meta WHERE deployment=$1`, l.deployment).Scan(&epoch, &owner)
	return epoch, owner, err
}

// TransferOwnership atomically advances the authority epoch.
func (l *Ledger) TransferOwnership(ctx context.Context, newOwner string, newEpoch int64) error {
	tag, err := l.pool.Exec(ctx, `UPDATE ledger_meta SET authority_epoch=$2, owner=$3 WHERE deployment=$1 AND authority_epoch < $2`, l.deployment, newEpoch, newOwner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: ownership transfer refused (epoch must advance)")
	}
	return nil
}

// ReservationRow mirrors the reservations table.
type ReservationRow struct {
	OpID               string
	RequestID          string
	RequestDigest      string
	Tenant, Turn, Slot string
	SubjectDigest      string
	ExpectedHead       int64
	Epoch              int64
	Status             string
	StagedVersion      string
	PayloadDigest      string
	Bytes              int64
	Refs               []PlannedRef
}

// AdmissionRow mirrors the admissions table.
type AdmissionRow struct {
	Tenant, Turn, Slot string
	OpID               string
	RequestID          string
	RequestDigest      string
	SubjectDigest      string
	Key                string
	VersionID          string
	PayloadDigest      string
	Sequence           int64
	Epoch              int64
	Bytes              int64
	Fixture            bool
	// ExpectedHead is the CAS input (the head the commit expects), not a
	// stored column.
	ExpectedHead int64
}

// RefRow mirrors turn_refs.
type RefRow struct {
	Tenant, Turn, Slot string
	Key, VersionID     string
}

// ErrCoordinateHeld, ErrRequestIdentityConflict, ErrStaleEpoch,
// ErrStaleHead, ErrTerminal, ErrCapacity are designed ledger refusals.
var (
	ErrCoordinateHeld            = errors.New("ledger: admission coordinate already reserved or committed")
	ErrRequestIdentityConflict   = errors.New("ledger: request identity bound to a different request")
	ErrRequestCoordinateConflict = errors.New("ledger: request identity bound to a different coordinate")
	ErrStaleEpoch                = errors.New("ledger: write under stale authority epoch")
	ErrStaleHead                 = errors.New("ledger: expected-head CAS failed (stale head)")
	ErrTerminal                  = errors.New("ledger: turn head is terminal; no append permitted")
	ErrCapacity                  = errors.New("ledger: tenant capacity limit reached (capacity pause)")
)

// Reserve transactionally reserves both identity axes, the expected head
// and tenant capacity. An existing request with the same digest is returned
// unchanged (stable retry identity); the same request ID with a different
// digest refuses; a held coordinate refuses.
func (l *Ledger) Reserve(ctx context.Context, r ReservationRow) (*ReservationRow, error) {
	l.metrics.add("ledger_transactions", 1)
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// Stable retry identity first.
	var existing ReservationRow
	var existingScope json.RawMessage
	err = tx.QueryRow(ctx, `SELECT op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, status, staged_version, payload_digest, bytes, scope FROM reservations WHERE request_id=$1`, r.RequestID).
		Scan(&existing.OpID, &existing.RequestID, &existing.RequestDigest, &existing.Tenant, &existing.Turn, &existing.Slot, &existing.SubjectDigest, &existing.ExpectedHead, &existing.Epoch, &existing.Status, &existing.StagedVersion, &existing.PayloadDigest, &existing.Bytes, &existingScope)
	if err == nil {
		if existing.Tenant != r.Tenant || existing.Turn != r.Turn || existing.Slot != r.Slot {
			return nil, ErrRequestCoordinateConflict
		}
		if existing.RequestDigest != r.RequestDigest {
			return nil, ErrRequestIdentityConflict
		}
		existing.Refs = parseScopeRefs(existingScope)
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		l.metrics.add("ledger_idempotent_reserve_hits", 1)
		return &existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	// Dual identity: partial unique coordinate index + request unique index.
	epoch, _, err := l.CurrentEpochTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	if r.Epoch != 0 && r.Epoch != epoch {
		return nil, ErrStaleEpoch
	}
	r.Epoch = epoch
	var head int64
	var terminal bool
	err = tx.QueryRow(ctx, `SELECT head, terminal FROM turns WHERE tenant=$1 AND turn=$2 FOR UPDATE`, r.Tenant, r.Turn).Scan(&head, &terminal)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := tx.Exec(ctx, `INSERT INTO turns(tenant, turn, head, terminal, epoch) VALUES($1,$2,0,false,$3) ON CONFLICT (tenant, turn) DO NOTHING`, r.Tenant, r.Turn, epoch); err != nil {
			return nil, err
		}
		if err := tx.QueryRow(ctx, `SELECT head, terminal FROM turns WHERE tenant=$1 AND turn=$2 FOR UPDATE`, r.Tenant, r.Turn).Scan(&head, &terminal); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if terminal {
		return nil, ErrTerminal
	}
	r.ExpectedHead = head
	// Tenant capacity accounting (reservations hold pending usage).
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_capacity(tenant, admission_limit, bytes_limit) VALUES($1, 32, 262144) ON CONFLICT (tenant) DO NOTHING`, r.Tenant); err != nil {
		return nil, err
	}
	var used, pending, bytesUsed, bytesPending, limit, bytesLimit int64
	if err := tx.QueryRow(ctx, `SELECT admissions_used, pending_admissions, bytes_used, pending_bytes, admission_limit, bytes_limit FROM tenant_capacity WHERE tenant=$1 FOR UPDATE`, r.Tenant).
		Scan(&used, &pending, &bytesUsed, &bytesPending, &limit, &bytesLimit); err != nil {
		return nil, err
	}
	if used+pending+1 > limit || bytesUsed+bytesPending+r.Bytes > bytesLimit {
		return nil, ErrCapacity
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_capacity SET pending_admissions=pending_admissions+1, pending_bytes=pending_bytes+$2 WHERE tenant=$1`, r.Tenant, r.Bytes); err != nil {
		return nil, err
	}
	scopeJSON, _ := json.Marshal(map[string]any{"refs": r.Refs})
	if _, err := tx.Exec(ctx, `INSERT INTO reservations(op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, scope, status, staged_version, payload_digest, bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'',$12,$13)`,
		r.OpID, r.RequestID, r.RequestDigest, r.Tenant, r.Turn, r.Slot, r.SubjectDigest, r.ExpectedHead, r.Epoch, scopeJSON, resPending, r.PayloadDigest, r.Bytes); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrCoordinateHeld
		}
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	dup := r
	return &dup, nil
}

// isUniqueViolation classifies PostgreSQL unique-constraint failures.
func isUniqueViolation(err error) bool {
	var pgErr interface{ SQLState() string }
	if errors.As(err, &pgErr) {
		return pgErr.SQLState() == "23505"
	}
	return false
}

// CurrentEpochTx reads the epoch inside a transaction.
func (l *Ledger) CurrentEpochTx(ctx context.Context, tx pgx.Tx) (int64, string, error) {
	var epoch int64
	var owner string
	err := tx.QueryRow(ctx, `SELECT authority_epoch, owner FROM ledger_meta WHERE deployment=$1`, l.deployment).Scan(&epoch, &owner)
	return epoch, owner, err
}

// RestoreReservation re-establishes a pending reservation from an
// independently durable write-ahead intent after an ordinary-domain
// rollback lost the row (round-2 §3). The pending capacity obligation is
// re-accrued only when the row is actually inserted, so repeated recovery
// passes do not double-count the obligation.
func (l *Ledger) RestoreReservation(ctx context.Context, r ReservationRow) error {
	l.metrics.add("ledger_transactions", 1)
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	scopeJSON, err := json.Marshal(map[string]any{"refs": r.Refs})
	if err != nil {
		return err
	}
	var inserted string
	err = tx.QueryRow(ctx, `INSERT INTO reservations(op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, scope, status, staged_version, payload_digest, bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'',$12,$13) ON CONFLICT (op_id) DO NOTHING RETURNING op_id`,
		r.OpID, r.RequestID, r.RequestDigest, r.Tenant, r.Turn, r.Slot, r.SubjectDigest, r.ExpectedHead, r.Epoch, scopeJSON, r.Status, r.PayloadDigest, r.Bytes).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		// Already re-established by an earlier recovery pass.
		return tx.Commit(ctx)
	}
	if err != nil {
		return err
	}
	// Seed the turn row at the intent's expected head so the resumed
	// commit's CAS advances it exactly once.
	if _, err := tx.Exec(ctx, `INSERT INTO turns(tenant, turn, head, terminal, epoch) VALUES($1,$2,$3,false,$4) ON CONFLICT (tenant, turn) DO NOTHING`, r.Tenant, r.Turn, r.ExpectedHead, r.Epoch); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_capacity(tenant, admission_limit, bytes_limit) VALUES($1, 32, 262144) ON CONFLICT (tenant) DO NOTHING`, r.Tenant); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_capacity SET pending_admissions=pending_admissions+1, pending_bytes=pending_bytes+$2 WHERE tenant=$1`, r.Tenant, r.Bytes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UpdateReservationStatus records a protocol state transition.
func (l *Ledger) UpdateReservationStatus(ctx context.Context, opID, status string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE reservations SET status=$2 WHERE op_id=$1`, opID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: reservation not found")
	}
	return nil
}

// SetStaged records the observed staged version and status.
func (l *Ledger) SetStaged(ctx context.Context, opID, versionID, status string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE reservations SET staged_version=$2, status=$3 WHERE op_id=$1`, opID, versionID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: reservation not found")
	}
	return nil
}

// ReservationByOpID loads one reservation.
func (l *Ledger) ReservationByOpID(ctx context.Context, opID string) (*ReservationRow, error) {
	var r ReservationRow
	err := l.pool.QueryRow(ctx, `SELECT op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, status, staged_version, payload_digest, bytes FROM reservations WHERE op_id=$1`, opID).
		Scan(&r.OpID, &r.RequestID, &r.RequestDigest, &r.Tenant, &r.Turn, &r.Slot, &r.SubjectDigest, &r.ExpectedHead, &r.Epoch, &r.Status, &r.StagedVersion, &r.PayloadDigest, &r.Bytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// OpenReservations returns reservations not in a terminal state.
func (l *Ledger) OpenReservations(ctx context.Context) ([]ReservationRow, error) {
	rows, err := l.pool.Query(ctx, `SELECT op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, status, staged_version, payload_digest, bytes, scope FROM reservations WHERE status IN ('pending','staged','committed','ambiguous') ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReservationRow
	for rows.Next() {
		var r ReservationRow
		var scope json.RawMessage
		if err := rows.Scan(&r.OpID, &r.RequestID, &r.RequestDigest, &r.Tenant, &r.Turn, &r.Slot, &r.SubjectDigest, &r.ExpectedHead, &r.Epoch, &r.Status, &r.StagedVersion, &r.PayloadDigest, &r.Bytes, &scope); err != nil {
			return nil, err
		}
		r.Refs = parseScopeRefs(scope)
		out = append(out, r)
	}
	return out, rows.Err()
}

// parseScopeRefs recovers the planned reference bindings from the durable
// reservation scope.
func parseScopeRefs(scope json.RawMessage) []PlannedRef {
	var s struct {
		Refs []PlannedRef `json:"refs"`
	}
	if len(scope) == 0 || json.Unmarshal(scope, &s) != nil {
		return nil
	}
	return s.Refs
}

// CommitAdmission performs the owner-fenced logical publication: expected-
// head CAS, both identity bindings, reference indexes and reservation
// settlement in one transaction. It is the linearization point.
func (l *Ledger) CommitAdmission(ctx context.Context, a AdmissionRow, refs []RefRow) error {
	l.metrics.add("ledger_transactions", 1)
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	epoch, _, err := l.CurrentEpochTx(ctx, tx)
	if err != nil {
		return err
	}
	if epoch != a.Epoch {
		return ErrStaleEpoch
	}
	res, err := l.reservationTx(ctx, tx, a.OpID)
	if err != nil {
		return err
	}
	if res == nil {
		// Fixture admissions (harness or journal repair path) have no
		// reservation; seed the turn row at the EXPECTED head so the CAS
		// below advances it exactly once.
		if _, err := tx.Exec(ctx, `INSERT INTO turns(tenant, turn, head, terminal, epoch) VALUES($1,$2,$3,false,$4) ON CONFLICT (tenant, turn) DO NOTHING`, a.Tenant, a.Turn, a.ExpectedHead, a.Epoch); err != nil {
			return err
		}
	} else if res.Status == resCommitted || res.Status == resDelivered {
		return nil // already published: no duplicate logical publication
	}
	tag, err := tx.Exec(ctx, `UPDATE turns SET head=head+1, epoch=$3 WHERE tenant=$1 AND turn=$2 AND head=$4 AND NOT terminal`,
		a.Tenant, a.Turn, a.Epoch, a.ExpectedHead)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		// Distinguish terminal from stale head for attribution.
		var terminal bool
		if err := tx.QueryRow(ctx, `SELECT terminal FROM turns WHERE tenant=$1 AND turn=$2`, a.Tenant, a.Turn).Scan(&terminal); err == nil && terminal {
			return ErrTerminal
		}
		return ErrStaleHead
	}
	if _, err := tx.Exec(ctx, `INSERT INTO admissions(tenant, turn, slot, op_id, request_id, request_digest, subject_digest, key, version_id, payload_digest, sequence, epoch, bytes, fixture) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		a.Tenant, a.Turn, a.Slot, a.OpID, a.RequestID, a.RequestDigest, a.SubjectDigest, a.Key, a.VersionID, a.PayloadDigest, a.Sequence, a.Epoch, a.Bytes, a.Fixture); err != nil {
		if isUniqueViolation(err) {
			return ErrCoordinateHeld
		}
		return err
	}
	for _, ref := range refs {
		if _, err := tx.Exec(ctx, `INSERT INTO turn_refs(tenant, turn, slot, ref_key, ref_version) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, ref.Tenant, ref.Turn, ref.Slot, ref.Key, ref.VersionID); err != nil {
			return err
		}
	}
	if res != nil {
		if _, err := tx.Exec(ctx, `UPDATE reservations SET status=$2 WHERE op_id=$1`, a.OpID, resCommitted); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenant_capacity SET pending_admissions=pending_admissions-1, pending_bytes=pending_bytes-$2, admissions_used=admissions_used+1, bytes_used=bytes_used+$2 WHERE tenant=$1`, a.Tenant, a.Bytes); err != nil {
			return err
		}
	} else if a.Fixture {
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_capacity(tenant, admission_limit, bytes_limit) VALUES($1,32,262144) ON CONFLICT (tenant) DO NOTHING`, a.Tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenant_capacity SET admissions_used=admissions_used+1, bytes_used=bytes_used+$2 WHERE tenant=$1`, a.Tenant, a.Bytes); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (l *Ledger) reservationTx(ctx context.Context, tx pgx.Tx, opID string) (*ReservationRow, error) {
	var r ReservationRow
	err := tx.QueryRow(ctx, `SELECT op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, status, staged_version, payload_digest, bytes FROM reservations WHERE op_id=$1 FOR UPDATE`, opID).
		Scan(&r.OpID, &r.RequestID, &r.RequestDigest, &r.Tenant, &r.Turn, &r.Slot, &r.SubjectDigest, &r.ExpectedHead, &r.Epoch, &r.Status, &r.StagedVersion, &r.PayloadDigest, &r.Bytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// MarkTerminal commits the terminal head state.
func (l *Ledger) MarkTerminal(ctx context.Context, tenant, turn string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE turns SET terminal=true WHERE tenant=$1 AND turn=$2 AND NOT terminal`, tenant, turn)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: terminal transition refused")
	}
	return nil
}

// TurnHead returns the current head and terminal flag.
func (l *Ledger) TurnHead(ctx context.Context, tenant, turn string) (int64, bool, error) {
	var head int64
	var terminal bool
	err := l.pool.QueryRow(ctx, `SELECT head, terminal FROM turns WHERE tenant=$1 AND turn=$2`, tenant, turn).Scan(&head, &terminal)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return head, terminal, err
}

// Admission loads one committed member.
func (l *Ledger) Admission(ctx context.Context, tenant, turn, slot string) (*AdmissionRow, error) {
	var a AdmissionRow
	err := l.pool.QueryRow(ctx, `SELECT tenant, turn, slot, op_id, request_id, request_digest, subject_digest, key, version_id, payload_digest, sequence, epoch, bytes, fixture FROM admissions WHERE tenant=$1 AND turn=$2 AND slot=$3`, tenant, turn, slot).
		Scan(&a.Tenant, &a.Turn, &a.Slot, &a.OpID, &a.RequestID, &a.RequestDigest, &a.SubjectDigest, &a.Key, &a.VersionID, &a.PayloadDigest, &a.Sequence, &a.Epoch, &a.Bytes, &a.Fixture)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// Admissions lists committed membership for a tenant.
func (l *Ledger) Admissions(ctx context.Context, tenant string) ([]AdmissionRow, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, turn, slot, op_id, request_id, request_digest, subject_digest, key, version_id, payload_digest, sequence, epoch, bytes, fixture FROM admissions WHERE tenant=$1 ORDER BY turn, slot`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdmissionRow
	for rows.Next() {
		var a AdmissionRow
		if err := rows.Scan(&a.Tenant, &a.Turn, &a.Slot, &a.OpID, &a.RequestID, &a.RequestDigest, &a.SubjectDigest, &a.Key, &a.VersionID, &a.PayloadDigest, &a.Sequence, &a.Epoch, &a.Bytes, &a.Fixture); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Refs returns the reference index rows for a tenant.
func (l *Ledger) Refs(ctx context.Context, tenant string) ([]RefRow, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, turn, slot, ref_key, ref_version FROM turn_refs WHERE tenant=$1 ORDER BY turn, slot, ref_key`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RefRow
	for rows.Next() {
		var r RefRow
		if err := rows.Scan(&r.Tenant, &r.Turn, &r.Slot, &r.Key, &r.VersionID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RefsFor returns the committed reference bindings for one admission
// coordinate (round-3 §2: exact-agreement of the ledger reference index
// against the journal-proven reference set).
func (l *Ledger) RefsFor(ctx context.Context, tenant, turn, slot string) ([]PlannedRef, error) {
	rows, err := l.pool.Query(ctx, `SELECT ref_key, ref_version FROM turn_refs WHERE tenant=$1 AND turn=$2 AND slot=$3 ORDER BY ref_key, ref_version`, tenant, turn, slot)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlannedRef
	for rows.Next() {
		var p PlannedRef
		if err := rows.Scan(&p.Key, &p.VersionID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AdmissionByEvidence loads the committed member that owns the exact native
// evidence identity (key, version) — the reverse-direction lookup for
// shared-reference evidence verification (round-3 §2).
func (l *Ledger) AdmissionByEvidence(ctx context.Context, key, versionID string) (*AdmissionRow, error) {
	var a AdmissionRow
	err := l.pool.QueryRow(ctx, `SELECT tenant, turn, slot, op_id, request_id, request_digest, subject_digest, key, version_id, payload_digest, sequence, epoch, bytes, fixture FROM admissions WHERE key=$1 AND version_id=$2`, key, versionID).
		Scan(&a.Tenant, &a.Turn, &a.Slot, &a.OpID, &a.RequestID, &a.RequestDigest, &a.SubjectDigest, &a.Key, &a.VersionID, &a.PayloadDigest, &a.Sequence, &a.Epoch, &a.Bytes, &a.Fixture)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// PendingReservations lists reservations that are expected inventory.
func (l *Ledger) PendingReservations(ctx context.Context, tenant string) ([]ReservationRow, error) {
	rows, err := l.pool.Query(ctx, `SELECT op_id, request_id, request_digest, tenant, turn, slot, subject_digest, expected_head, epoch, status, staged_version, payload_digest, bytes FROM reservations WHERE tenant=$1 AND status IN ('pending','staged','ambiguous') ORDER BY created_at`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReservationRow
	for rows.Next() {
		var r ReservationRow
		if err := rows.Scan(&r.OpID, &r.RequestID, &r.RequestDigest, &r.Tenant, &r.Turn, &r.Slot, &r.SubjectDigest, &r.ExpectedHead, &r.Epoch, &r.Status, &r.StagedVersion, &r.PayloadDigest, &r.Bytes); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Capacity returns current tenant capacity accounting.
func (l *Ledger) Capacity(ctx context.Context, tenant string) (used, pending int64, err error) {
	err = l.pool.QueryRow(ctx, `SELECT admissions_used, pending_admissions FROM tenant_capacity WHERE tenant=$1`, tenant).Scan(&used, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, nil
	}
	return used, pending, err
}

// UpsertObligation records or updates a dispatch obligation.
func (l *Ledger) UpsertObligation(ctx context.Context, opID string, journalSeq int64, digest, state string) error {
	_, err := l.pool.Exec(ctx, `INSERT INTO dispatch_obligations(op_id, journal_seq, grant_digest, state, attempts, updated_at) VALUES($1,$2,$3,$4,1,now()) ON CONFLICT (op_id) DO UPDATE SET state=$4, attempts=dispatch_obligations.attempts+1, updated_at=now()`, opID, journalSeq, digest, state)
	return err
}

// ObligationRow mirrors dispatch_obligations.
type ObligationRow struct {
	OpID        string
	JournalSeq  int64
	GrantDigest string
	State       string
	Attempts    int64
}

// Obligations lists all dispatch obligations.
func (l *Ledger) Obligations(ctx context.Context) ([]ObligationRow, error) {
	rows, err := l.pool.Query(ctx, `SELECT op_id, journal_seq, grant_digest, state, attempts FROM dispatch_obligations ORDER BY journal_seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ObligationRow
	for rows.Next() {
		var o ObligationRow
		if err := rows.Scan(&o.OpID, &o.JournalSeq, &o.GrantDigest, &o.State, &o.Attempts); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ObligationsByOpID loads one obligation.
func (l *Ledger) ObligationsByOpID(ctx context.Context, opID string) (*ObligationRow, error) {
	var o ObligationRow
	err := l.pool.QueryRow(ctx, `SELECT op_id, journal_seq, grant_digest, state, attempts FROM dispatch_obligations WHERE op_id=$1`, opID).Scan(&o.OpID, &o.JournalSeq, &o.GrantDigest, &o.State, &o.Attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// SetObligationState transitions an obligation state.
func (l *Ledger) SetObligationState(ctx context.Context, opID, state string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE dispatch_obligations SET state=$2, updated_at=now() WHERE op_id=$1`, opID, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: obligation not found")
	}
	return nil
}

// Holds lists hold rows for a tenant.
func (l *Ledger) Holds(ctx context.Context, tenant string) ([]map[string]any, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, turn, slot, epoch, state FROM holds WHERE tenant=$1 ORDER BY turn, slot`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var tenant, turn, slot, state string
		var epoch int64
		if err := rows.Scan(&tenant, &turn, &slot, &epoch, &state); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"tenant": tenant, "turn": turn, "slot": slot, "epoch": epoch, "state": state})
	}
	return out, rows.Err()
}

// GoverningDigest binds the current governing state (epoch, owner, hold and
// plan states) for journal continuity.
func (l *Ledger) GoverningDigest(ctx context.Context) (string, error) {
	epoch, owner, err := l.CurrentEpoch(ctx)
	if err != nil {
		return "", err
	}
	holds, err := l.allHolds(ctx)
	if err != nil {
		return "", err
	}
	plans, err := l.allPlans(ctx)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]any{"epoch": epoch, "owner": owner, "holds": holds, "plans": plans})
	if err != nil {
		return "", err
	}
	return digestHex(payload), nil
}

func (l *Ledger) allHolds(ctx context.Context) ([]map[string]any, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, turn, slot, epoch, state FROM holds ORDER BY tenant, turn, slot`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var tenant, turn, slot, state string
		var epoch int64
		if err := rows.Scan(&tenant, &turn, &slot, &epoch, &state); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"tenant": tenant, "turn": turn, "slot": slot, "epoch": epoch, "state": state})
	}
	return out, rows.Err()
}

func (l *Ledger) allPlans(ctx context.Context) ([]map[string]any, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, key, version_id, state, authority FROM disposal_plans ORDER BY tenant, key, version_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var tenant, key, version, state, authority string
		if err := rows.Scan(&tenant, &key, &version, &state, &authority); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"tenant": tenant, "key": key, "version_id": version, "state": state, "authority": authority})
	}
	return out, rows.Err()
}

// PlaceHold inserts a protective hold (pending until verified effective).
func (l *Ledger) PlaceHold(ctx context.Context, tenant, turn, slot string, epoch int64) error {
	_, err := l.pool.Exec(ctx, `INSERT INTO holds(tenant, turn, slot, epoch, state) VALUES($1,$2,$3,$4,$5) ON CONFLICT (tenant, turn, slot) DO NOTHING`, tenant, turn, slot, epoch, holdPending)
	return err
}

// SetHoldState transitions a hold state.
func (l *Ledger) SetHoldState(ctx context.Context, tenant, turn, slot, state string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE holds SET state=$4 WHERE tenant=$1 AND turn=$2 AND slot=$3`, tenant, turn, slot, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: hold not found")
	}
	return nil
}

// AddPlan records an exact (key, version) disposal plan row.
func (l *Ledger) AddPlan(ctx context.Context, tenant, key, version, authority string) error {
	_, err := l.pool.Exec(ctx, `INSERT INTO disposal_plans(tenant, key, version_id, state, authority) VALUES($1,$2,$3,'planned',$4) ON CONFLICT (tenant, key, version_id) DO NOTHING`, tenant, key, version, authority)
	return err
}

// SetPlanState transitions a plan state.
func (l *Ledger) SetPlanState(ctx context.Context, tenant, key, version, state string) error {
	tag, err := l.pool.Exec(ctx, `UPDATE disposal_plans SET state=$4 WHERE tenant=$1 AND key=$2 AND version_id=$3`, tenant, key, version, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pp09proto: plan not found")
	}
	return nil
}

// PlansFor lists plan rows for a tenant.
func (l *Ledger) PlansFor(ctx context.Context, tenant string) ([]map[string]any, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant, key, version_id, state, authority FROM disposal_plans WHERE tenant=$1 ORDER BY key, version_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var tenant, key, version, state, authority string
		if err := rows.Scan(&tenant, &key, &version, &state, &authority); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"tenant": tenant, "key": key, "version_id": version, "state": state, "authority": authority})
	}
	return out, rows.Err()
}

// RecordExport persists an export snapshot outcome.
func (l *Ledger) RecordExport(ctx context.Context, snapshotID, tenant, turn, state string, members map[string]any) error {
	b, err := json.Marshal(members)
	if err != nil {
		return err
	}
	_, err = l.pool.Exec(ctx, `INSERT INTO export_snapshots(snapshot_id, tenant, turn, state, members) VALUES($1,$2,$3,$4,$5)`, snapshotID, tenant, turn, state, b)
	return err
}

// LedgerSnapshot is the full logical state for rollback drills.
type LedgerSnapshot struct {
	Taken time.Time
	Rows  map[string][]map[string]any
}

var snapshotTables = []string{"ledger_meta", "turns", "reservations", "admissions", "turn_refs", "tenant_capacity", "dispatch_obligations", "holds", "disposal_plans", "export_snapshots"}

// Snapshot captures the full logical state.
func (l *Ledger) Snapshot(ctx context.Context) (*LedgerSnapshot, error) {
	s := &LedgerSnapshot{Taken: time.Now().UTC(), Rows: map[string][]map[string]any{}}
	for _, table := range snapshotTables {
		rows, err := l.pool.Query(ctx, "SELECT to_jsonb(t) FROM v2."+table+" t")
		if err != nil {
			return nil, err
		}
		var out []map[string]any
		for rows.Next() {
			var m map[string]any
			if err := rows.Scan(&m); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, m)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		s.Rows[table] = out
	}
	return s, nil
}

// Restore rolls the logical state back to a snapshot (deterministic in-test
// coordinated rollback; the journal and receiver domains are untouched).
func (l *Ledger) Restore(ctx context.Context, s *LedgerSnapshot) error {
	l.metrics.add("ledger_restores", 1)
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, table := range snapshotTables {
		if _, err := tx.Exec(ctx, "DELETE FROM v2."+table); err != nil {
			return err
		}
	}
	// Insert order respects foreign-key-free schema; ledger_meta first.
	for _, table := range snapshotTables {
		for _, m := range s.Rows[table] {
			cols, args, placeholders := insertParts(m)
			if len(cols) == 0 {
				continue
			}
			if _, err := tx.Exec(ctx, fmt.Sprintf("INSERT INTO v2.%s(%s) VALUES(%s)", table, cols, placeholders), args...); err != nil {
				return fmt.Errorf("pp09proto: restore %s: %w", table, err)
			}
		}
	}
	return tx.Commit(ctx)
}

func insertParts(m map[string]any) (cols string, args []any, placeholders string) {
	i := 0
	for k, v := range m {
		if i > 0 {
			cols += ","
			placeholders += ","
		}
		cols += `"` + k + `"`
		placeholders += fmt.Sprintf("$%d", i+1)
		args = append(args, v)
		i++
	}
	return cols, args, placeholders
}
