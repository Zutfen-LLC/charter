package records

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxSyntheticReadPage = 50

type SyntheticProtectedReads struct {
	fixture          *SyntheticMembership
	cursor           cipher.AEAD
	cursorOpens      atomic.Uint64
	cursorSeals      atomic.Uint64
	readEntries      atomic.Uint64
	cursorEntries    atomic.Uint64
	cursorStructural atomic.Uint64
}

// CursorOperationCounts reports actual AEAD calls on this store instance.
// It neither exposes the cursor key nor changes cursor acceptance.
func (s *SyntheticProtectedReads) CursorOperationCounts() (opens, seals uint64) {
	return s.cursorOpens.Load(), s.cursorSeals.Load()
}

// CursorProcessingCounts reports how far a protected read reached on this
// exact store instance, in the order the read path executes. ReadEntries
// counts entries into Read: request-shape validation and HTTP parameter
// acceptance happen there, before the tenant-fenced transaction and the
// continuity gate, so a gate-closed request still counts one. DecoderEntries
// counts entries into the cursor decoder with a token; the decoder runs only
// inside the release operation after the gate has passed, so it is the
// cursor-processing stage the gate ordering is stated against.
// StructuralRefusals counts tokens the decoder rejected before any key use
// (encoding, head commitment, length); Opens and Seals are the actual AEAD
// calls. Like CursorOperationCounts it only reads monotonic counters: it
// neither exposes the cursor key nor changes cursor acceptance.
type CursorProcessingCounts struct {
	ReadEntries, DecoderEntries, StructuralRefusals, Opens, Seals uint64
}

// CursorProcessingCounts returns the per-instance cursor-processing stages.
func (s *SyntheticProtectedReads) CursorProcessingCounts() CursorProcessingCounts {
	return CursorProcessingCounts{
		ReadEntries:        s.readEntries.Load(),
		DecoderEntries:     s.cursorEntries.Load(),
		StructuralRefusals: s.cursorStructural.Load(),
		Opens:              s.cursorOpens.Load(),
		Seals:              s.cursorSeals.Load(),
	}
}

// NewSyntheticProtectedReadStore requires explicit isolated fixture credentials.
// The old membership composition intentionally rejects these additional ACLs.
func NewSyntheticProtectedReadStore(ctx context.Context, inspection *SyntheticInspection, identityDB *pgxpool.Pool) (*SyntheticProtectedReads, error) {
	if inspection == nil {
		return nil, ErrSyntheticUnavailable
	}
	var membership bool
	if err := checkSyntheticComposition(ctx, inspection.service.Store.DB, identityDB, &membership, true); err != nil {
		return nil, fmt.Errorf("%w (store composition: %v)", ErrSyntheticUnavailable, err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, ErrSyntheticUnavailable
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrSyntheticUnavailable
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrSyntheticUnavailable
	}
	return &SyntheticProtectedReads{fixture: NewSyntheticMembershipStore(inspection), cursor: aead}, nil
}

func (s *SyntheticProtectedReads) transaction(ctx context.Context, p store.Principal, op func(context.Context, pgx.Tx, store.Principal) error) error {
	return s.fixture.transaction(ctx, p, op)
}

type SyntheticReadQuery struct {
	Grant, Project, Matter, Projection string
	State, Outcome, Cursor             string
	Limit                              int
}

type SyntheticReadRow struct {
	HoldID  string     `json:"hold_id,omitempty"`
	State   string     `json:"state,omitempty"`
	Action  string     `json:"action,omitempty"`
	Outcome string     `json:"outcome,omitempty"`
	At      *time.Time `json:"at,omitempty"`
}

type SyntheticReadPage struct {
	Rows       []SyntheticReadRow `json:"rows"`
	Count      int                `json:"count"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

func (q SyntheticReadQuery) valid() bool {
	if q.Limit < 1 || q.Limit > MaxSyntheticReadPage || len(q.Cursor) > 128 {
		return false
	}
	switch q.Projection {
	case ProjectionLifecycle:
		return q.Outcome == "" && (q.State == "" || slices.Contains([]string{HoldPending, HoldEffective, HoldFailed, HoldReleased}, q.State))
	case ProjectionAudit:
		return q.State == "" && (q.Outcome == "" || slices.Contains([]string{"allow", "deny", "unknown"}, q.Outcome))
	default:
		return false
	}
}

// A grant and its complete authorized query are associated data. Only the
// fixed-width ordering key is sealed; even the audit sequence is not public.
func readCursorBinding(p store.Principal, q SyntheticReadQuery, r readIntent, g readGrant) ([]byte, error) {
	return json.Marshal([]any{"pp10-read-keyset-asc-v1", p.TenantID, p.UserID, q.Grant, q.Projection, q.Project, q.Matter,
		q.State, q.Outcome, q.Limit, r.digest, g.ExpiresAt.UTC().UnixMicro()})
}

func (s *SyntheticProtectedReads) readCursor(ctx context.Context, projection, token string, binding []byte) (string, error) {
	if token == "" {
		return "", nil
	}
	s.cursorEntries.Add(1)
	structural := func() (string, error) {
		s.cursorStructural.Add(1)
		return "", ErrNotFound
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(sealed) != token {
		return structural()
	}
	prefix, err := cursorHeadCommitment(ctx)
	if err != nil {
		return structural()
	}
	keyLen := 16
	if projection == ProjectionAudit {
		keyLen = 8
	}
	if len(sealed) != len(prefix)+keyLen+s.cursor.Overhead() || !bytes.Equal(sealed[:len(prefix)], prefix) {
		return structural()
	}
	sealed = sealed[len(prefix):]
	s.cursorOpens.Add(1)
	key, err := s.cursor.Open(nil, nil, sealed, binding)
	if err != nil {
		return "", ErrNotFound
	}
	if projection == ProjectionAudit {
		if len(key) != 8 {
			return "", ErrNotFound
		}
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(key)), 10), nil
	}
	if len(key) != 16 {
		return "", ErrNotFound
	}
	return hex.EncodeToString(key), nil
}

func (s *SyntheticProtectedReads) nextCursor(ctx context.Context, projection, last string, binding []byte) (string, error) {
	var key []byte
	if projection == ProjectionAudit {
		value, err := strconv.ParseInt(last, 10, 64)
		if err != nil {
			return "", err
		}
		key = binary.BigEndian.AppendUint64(nil, uint64(value))
	} else {
		var err error
		key, err = hex.DecodeString(strings.ReplaceAll(last, "-", ""))
		if err != nil {
			return "", err
		}
	}
	prefix, err := cursorHeadCommitment(ctx)
	if err != nil {
		return "", err
	}
	s.cursorSeals.Add(1)
	return base64.RawURLEncoding.EncodeToString(s.cursor.Seal(prefix, nil, key, binding)), nil
}

func readReleaseLive(ctx context.Context, tx pgx.Tx, expiry time.Time) error {
	live, err := membershipUnexpired(ctx, tx, expiry)
	if err != nil || !live {
		return ErrSyntheticUnavailable
	}
	return nil
}

func (s *SyntheticProtectedReads) Read(ctx context.Context, p store.Principal, q SyntheticReadQuery) (SyntheticReadPage, error) {
	s.readEntries.Add(1)
	if !membershipIDs(&q.Grant, &q.Project, &q.Matter) || !q.valid() {
		return SyntheticReadPage{}, ErrNotFound
	}
	var out SyntheticReadPage
	err := s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		r, g, err := findReadIntent(ctx, tx, p.TenantID, q.Grant, true)
		if err != nil {
			return err
		}
		if p.UserID != r.reader || q.Project != r.project || q.Matter != r.matter {
			return ErrNotFound
		}
		scope, err := loadReadPolicy(ctx, tx, p.TenantID, r.project, r.matter)
		if err != nil {
			return err
		}
		if q.Projection != r.projection {
			return r.audit(ctx, tx, p, "read", "scope", nil)
		}
		if g.revoked {
			return r.audit(ctx, tx, p, "read", "revoked", nil)
		}
		// A recovery invalidation is a durable negative authority decision:
		// the gap-touched grant must not serve reads even while its row is
		// otherwise live (D-3/D-9; the membership family enforces the same
		// refusal at its read path).
		var invalidated bool
		if err := tx.QueryRow(ctx, `SELECT true FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_read_grants' AND grant_id=$2`, p.TenantID, g.ID).Scan(&invalidated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if invalidated {
			return r.audit(ctx, tx, p, "read", "stale", nil)
		}
		stale, err := r.stale(ctx, tx, p.TenantID, scope)
		if err != nil {
			return err
		}
		owner, err := membershipEpochMatches(ctx, tx, p.TenantID, g.owner, g.ownerEpoch)
		if err != nil {
			return err
		}
		if stale || !owner || !slices.Contains(scope.owners, g.owner) {
			return r.audit(ctx, tx, p, "read", "stale", nil)
		}
		live, err := membershipUnexpired(ctx, tx, g.ExpiresAt)
		if err != nil {
			return err
		}
		if !live {
			return r.audit(ctx, tx, p, "read", "expired", nil)
		}
		binding, err := readCursorBinding(p, q, r, g)
		if err != nil {
			return err
		}
		binding, err = cursorAuthorityBinding(ctx, binding)
		if err != nil {
			return err
		}
		last, err := s.readCursor(ctx, q.Projection, q.Cursor, binding)
		if err != nil {
			return r.audit(ctx, tx, p, "read", "cursor", nil)
		}
		out, err = s.page(ctx, tx, p.TenantID, r, q, last, binding)
		if err != nil {
			return err
		}
		if err := r.audit(ctx, tx, p, "read", "", &g.ID); err != nil {
			return err
		}
		// The tenant fence remains held through commit. A wait during projection
		// or audit may consume the grant lifetime; roll back the allow in that case.
		return readReleaseLive(ctx, tx, g.ExpiresAt)
	})
	if err != nil {
		return SyntheticReadPage{}, err
	}
	return out, nil
}

func (s *SyntheticProtectedReads) page(ctx context.Context, tx pgx.Tx, tenant string, r readIntent, q SyntheticReadQuery, last string, binding []byte) (SyntheticReadPage, error) {
	var rows pgx.Rows
	var err error
	if r.projection == ProjectionLifecycle {
		rows, err = tx.Query(ctx, `SELECT h.id::text,h.state FROM holds h
 WHERE h.tenant_id=$1 AND h.matter_id=$2 AND ($3='' OR h.state=$3)
 AND (NULLIF($4,'') IS NULL OR h.id>NULLIF($4,'')::uuid) ORDER BY h.id LIMIT $5`, tenant, r.matter, q.State, last, q.Limit+1)
	} else {
		// Qualify the ordering key: the output's text cast must not sort
		// lexicographically while the cursor predicate compares integers.
		rows, err = tx.Query(ctx, `SELECT a.audit_id::text,a.action,a.outcome,a.created_at FROM synthetic_read_audit_source a
 WHERE a.tenant_id=$1 AND a.matter_id=$2 AND ($3='' OR a.outcome=$3)
 AND (NULLIF($4,'') IS NULL OR a.audit_id>NULLIF($4,'')::bigint) ORDER BY a.audit_id LIMIT $5`, tenant, r.matter, q.Outcome, last, q.Limit+1)
	}
	if err != nil {
		return SyntheticReadPage{}, err
	}
	defer rows.Close()
	out := SyntheticReadPage{Rows: make([]SyntheticReadRow, 0, q.Limit)}
	for rows.Next() {
		if len(out.Rows) == q.Limit {
			out.NextCursor, err = s.nextCursor(ctx, r.projection, last, binding)
			if err != nil {
				return SyntheticReadPage{}, err
			}
			break
		}
		var row SyntheticReadRow
		if r.projection == ProjectionLifecycle {
			err = rows.Scan(&row.HoldID, &row.State)
			last = row.HoldID
		} else {
			err = rows.Scan(&last, &row.Action, &row.Outcome, &row.At)
		}
		if err != nil {
			return SyntheticReadPage{}, err
		}
		out.Rows = append(out.Rows, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return SyntheticReadPage{}, err
	}
	out.Count = len(out.Rows)
	return out, nil
}
