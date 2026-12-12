package records

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

// GL-a (#33): ordinary protected-profile evidence inspection grants
// (ADR 0002 P02/P03/P06/P09/P11 inspection parts; docs/pp10-inspection-grants.md).
// Every operation runs on the records credential's pool (Service.Store.DB in
// the serving composition) inside one transaction under the tenant row lock,
// so request/approve/revoke/use serialize against each other and against
// ordinary lifecycle transactions. Content bytes are never loaded here: a
// successful authorization commits its allow decision first, and only then
// does the HTTP handler load and send bytes.

var (
	// ErrInspectionUnavailable: authority or decision append unavailable.
	// Sanitized 503 at the HTTP boundary; nothing is released.
	ErrInspectionUnavailable = errors.New("records: inspection authority unavailable")
	// ErrInspectionDenied: grant-path denial. HTTP 404, indistinguishable
	// from unknown/foreign.
	ErrInspectionDenied = errors.New("records: inspection denied")
	// ErrLegacyContentDenied: non-protected legacy content denial. HTTP 403
	// (the pre-existing legacy refusal status).
	ErrLegacyContentDenied = errors.New("records: legacy content denied")
	// ErrProtectedProfile: legacy content route in a protected tenant.
	// HTTP 404, same refusal as an unauthorized grant.
	ErrProtectedProfile = errors.New("records: tenant requires an inspection grant")
	errDecisionDeny     = errors.New("records: decision deny recorded")
)

// MaxInspectionTurns bounds one inspection request's turn selection.
const MaxInspectionTurns = 100

// DefaultEscalationText is returned when no eligible approver exists and the
// live policy configures no escalation text.
const DefaultEscalationText = "no escalation path configured"

// InspectionRequestInput is a sponsor's request to inspect named turns.
type InspectionRequestInput struct {
	ProjectID       string
	MatterID        string
	ReviewerID      string
	Purpose         string
	TurnIDs         []string
	LifetimeSeconds int64
}

// InspectionRequestReceipt is the request outcome. Escalation set (and no
// RequestID) means no request was created: no eligible distinct owner.
type InspectionRequestReceipt struct {
	RequestID    string `json:"request_id,omitempty"`
	IntentDigest string `json:"intent_digest,omitempty"`
	Escalation   string `json:"escalation,omitempty"`
}

// InspectionGrantReceipt is an approval outcome.
type InspectionGrantReceipt struct {
	GrantID   string    `json:"grant_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type glDecision struct {
	tenant, actor      string
	project, matter    *string
	operation, outcome string
	reason             string
	requestID, grantID *string
	turnID             *string
	objectSHA          *string
}

func sp(s string) *string { return &s }

func (s *Service) stageHook(stage string) {
	if s.Store != nil && s.Store.Hooks.InspectionStageHook != nil {
		s.Store.Hooks.InspectionStageHook(stage)
	}
}

func (s *Service) insertDecision(ctx context.Context, tx pgx.Tx, d glDecision) error {
	if s.Store != nil && s.Store.Hooks.InspectionDecisionFault != nil {
		if err := s.Store.Hooks.InspectionDecisionFault(d.operation); err != nil {
			return ErrInspectionUnavailable
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO inspection_decisions
		(tenant_id, actor_id, project_id, matter_id, operation, outcome, reason_class, request_id, grant_id, turn_id, object_sha)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, d.tenant, d.actor, d.project, d.matter,
		d.operation, d.outcome, d.reason, d.requestID, d.grantID, d.turnID, d.objectSHA); err != nil {
		return ErrInspectionUnavailable
	}
	return nil
}

// insertDecisionIfLive inserts an allow decision only while the DB clock is
// still before expiresAt (the use-path expiry recheck). written=false means
// the recheck failed and nothing was inserted.
func (s *Service) insertDecisionIfLive(ctx context.Context, tx pgx.Tx, d glDecision, expiresAt time.Time) (bool, error) {
	if s.Store != nil && s.Store.Hooks.InspectionDecisionFault != nil {
		if err := s.Store.Hooks.InspectionDecisionFault(d.operation); err != nil {
			return false, ErrInspectionUnavailable
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO inspection_decisions
		(tenant_id, actor_id, project_id, matter_id, operation, outcome, reason_class, request_id, grant_id, turn_id, object_sha)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11 WHERE clock_timestamp() < $12`,
		d.tenant, d.actor, d.project, d.matter, d.operation, d.outcome, d.reason,
		d.requestID, d.grantID, d.turnID, d.objectSHA, expiresAt)
	if err != nil {
		return false, ErrInspectionUnavailable
	}
	return tag.RowsAffected() == 1, nil
}

func lockTenantRow(ctx context.Context, tx pgx.Tx, tenant string) error {
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInspectionDenied
		}
		return err
	}
	return nil
}

func glUserState(ctx context.Context, tx pgx.Tx, tenant, user string) (generation int64, active bool, err error) {
	err = tx.QueryRow(ctx, `SELECT authority_generation, disabled_at IS NULL FROM users WHERE tenant_id=$1 AND id=$2`,
		tenant, user).Scan(&generation, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return generation, active, err
}

func glIsOfficer(ctx context.Context, tx pgx.Tx, tenant, user string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_roles r JOIN users u ON u.id=r.user_id AND u.tenant_id=r.tenant_id
		WHERE r.user_id=$1 AND r.tenant_id=$2 AND r.role='records_officer' AND u.disabled_at IS NULL)`, user, tenant).Scan(&ok)
	return ok, err
}

// glLiveAppointment returns the live appointment id for (tenant, project,
// user, kind), if any.
func glLiveAppointment(ctx context.Context, tx pgx.Tx, tenant, project, user, kind string) (string, bool, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM matter_appointments
		WHERE tenant_id=$1 AND project_id=$2 AND user_id=$3 AND kind=$4 AND ended_at IS NULL`,
		tenant, project, user, kind).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}

func glAppointmentLive(ctx context.Context, tx pgx.Tx, id string) (bool, error) {
	var live bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM matter_appointments WHERE id=$1 AND ended_at IS NULL)`, id).Scan(&live)
	return live, err
}

func glPolicyLive(ctx context.Context, tx pgx.Tx, id string) (bool, error) {
	var live bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM matter_inspection_policies WHERE id=$1 AND ended_at IS NULL)`, id).Scan(&live)
	return live, err
}

func glProtected(ctx context.Context, tx pgx.Tx, tenant string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_protected_profile WHERE tenant_id=$1)`, tenant).Scan(&ok)
	return ok, err
}

// TenantProtected reports whether the tenant has a protected profile row.
// Used by GET /v1/me; an unconfigured service reports false.
func (s *Service) TenantProtected(ctx context.Context, tenantID string) (bool, error) {
	if s == nil || s.Store == nil || s.Store.DB == nil {
		return false, nil
	}
	tenantID, ok := store.CanonicalID(tenantID)
	if !ok {
		return false, nil
	}
	var v bool
	err := s.Store.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_protected_profile WHERE tenant_id=$1)`, tenantID).Scan(&v)
	return v, err
}

func inspectionIntentDigest(tenant, project, matter string, turns []string, sponsor, reviewer, purpose string, lifetime int64, policyID string) []byte {
	encoded, _ := json.Marshal([]any{"gl-inspection-intent-v1", tenant, project, matter, turns, sponsor, reviewer, purpose, lifetime, policyID})
	sum := sha256.Sum256(encoded)
	return sum[:]
}

type glRequestRow struct {
	id, project, matter, sponsor, reviewer, purpose string
	turnIDs                                         []string
	lifetime                                        int64
	digest                                          []byte
	sponsorAppt, reviewerAppt, policyID             string
	sponsorGen, reviewerGen                         int64
}

func loadInspectionRequest(ctx context.Context, tx pgx.Tx, tenant, id string) (glRequestRow, error) {
	var r glRequestRow
	err := tx.QueryRow(ctx, `SELECT id::text, project_id::text, matter_id::text, sponsor_id::text, reviewer_id::text,
		turn_ids::text[], purpose, lifetime_seconds, intent_digest, sponsor_appointment_id::text,
		reviewer_appointment_id::text, policy_id::text, sponsor_authority_generation, reviewer_authority_generation
		FROM inspection_requests WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(
		&r.id, &r.project, &r.matter, &r.sponsor, &r.reviewer, &r.turnIDs, &r.purpose, &r.lifetime,
		&r.digest, &r.sponsorAppt, &r.reviewerAppt, &r.policyID, &r.sponsorGen, &r.reviewerGen)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

type glGrantRow struct {
	id, requestID, approver, approverAppt string
	approverGen                           int64
	approvedAt, expiresAt                 time.Time
	revokedAt                             *time.Time
	req                                   glRequestRow
}

// RequestInspection creates an inspection request. Escalation (no eligible
// distinct live owner) returns a receipt with Escalation set and no error;
// every other refusal is ErrInspectionDenied (404) after a deny decision
// where attributable.
func (s *Service) RequestInspection(ctx context.Context, p store.Principal, in InspectionRequestInput) (InspectionRequestReceipt, error) {
	p, ok := canonP(p)
	project, pok := store.CanonicalID(in.ProjectID)
	matter, mok := store.CanonicalID(in.MatterID)
	reviewer, rok := store.CanonicalID(in.ReviewerID)
	turns := make([]string, 0, len(in.TurnIDs))
	turnsOK := pok && mok && rok && len(in.TurnIDs) >= 1 && len(in.TurnIDs) <= MaxInspectionTurns &&
		in.LifetimeSeconds > 0 && len(in.Purpose) >= 1 && len(in.Purpose) <= 500 &&
		utf8.ValidString(in.Purpose) && !strings.ContainsRune(in.Purpose, '\x00')
	if turnsOK {
		for _, id := range in.TurnIDs {
			c, cok := store.CanonicalID(id)
			if !cok {
				turnsOK = false
				break
			}
			turns = append(turns, c)
		}
	}
	if turnsOK {
		slices.Sort(turns)
		for i := 1; i < len(turns); i++ {
			if turns[i] == turns[i-1] {
				turnsOK = false
			}
		}
	}
	if !ok || !turnsOK {
		return InspectionRequestReceipt{}, ErrInspectionDenied
	}
	var receipt InspectionRequestReceipt
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return receipt, ErrInspectionUnavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockTenantRow(ctx, tx, p.TenantID); err != nil {
		return receipt, err
	}
	deny := func(reason string) (InspectionRequestReceipt, error) {
		if derr := s.insertDecision(ctx, tx, glDecision{
			tenant: p.TenantID, actor: p.UserID, project: sp(project), matter: sp(matter),
			operation: "request", outcome: "deny", reason: reason,
		}); derr != nil {
			return receipt, derr
		}
		if err := tx.Commit(ctx); err != nil {
			return receipt, ErrInspectionUnavailable
		}
		return receipt, ErrInspectionDenied
	}
	protected, err := glProtected(ctx, tx, p.TenantID)
	if err != nil {
		return receipt, err
	}
	if !protected {
		return deny("protected_profile")
	}
	officer, err := glIsOfficer(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return receipt, err
	}
	sponsorAppt, live, err := glLiveAppointment(ctx, tx, p.TenantID, project, p.UserID, "sponsor")
	if err != nil {
		return receipt, err
	}
	if !officer || !live {
		return deny("not_sponsor")
	}
	if reviewer == p.UserID {
		return deny("separation_of_duties")
	}
	reviewerAppt, live, err := glLiveAppointment(ctx, tx, p.TenantID, project, reviewer, "reviewer")
	if err != nil {
		return receipt, err
	}
	if !live {
		return deny("appointment_ended")
	}
	reviewerGen, reviewerActive, err := glUserState(ctx, tx, p.TenantID, reviewer)
	if err != nil {
		return receipt, err
	}
	if !reviewerActive {
		return deny("authority_changed")
	}
	sponsorGen, _, err := glUserState(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return receipt, err
	}
	// Project must still map to the named matter.
	var mapped string
	err = tx.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, p.TenantID, project).Scan(&mapped)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && mapped != matter) {
		return deny("project_mismatch")
	}
	if err != nil {
		return receipt, err
	}
	// Live policy for tenant+project (partial unique index: at most one).
	var policyID string
	var policyMax int64
	var escalation *string
	err = tx.QueryRow(ctx, `SELECT id::text, max_lifetime_seconds, escalation_text FROM matter_inspection_policies
		WHERE tenant_id=$1 AND project_id=$2 AND ended_at IS NULL`, p.TenantID, project).Scan(&policyID, &policyMax, &escalation)
	if errors.Is(err, pgx.ErrNoRows) {
		return deny("policy_missing")
	}
	if err != nil {
		return receipt, err
	}
	if in.LifetimeSeconds > policyMax {
		return deny("lifetime_exceeded")
	}
	// Every turn must belong to this project+matter in the catalog.
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM retention_items
		WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3 AND turn_id = ANY($4::uuid[])`,
		p.TenantID, project, matter, turns).Scan(&n); err != nil {
		return receipt, err
	}
	if n != len(turns) {
		return deny("project_mismatch")
	}
	// A live owner appointment distinct from sponsor+reviewer, held by an
	// active user, must exist; otherwise escalation and no request.
	var ownerOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM matter_appointments a JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.user_id
		WHERE a.tenant_id=$1 AND a.project_id=$2 AND a.kind='owner' AND a.ended_at IS NULL
		AND u.disabled_at IS NULL AND a.user_id NOT IN ($3,$4))`, p.TenantID, project, p.UserID, reviewer).Scan(&ownerOK); err != nil {
		return receipt, err
	}
	if !ownerOK {
		receipt.Escalation = DefaultEscalationText
		if escalation != nil && *escalation != "" {
			receipt.Escalation = *escalation
		}
		if derr := s.insertDecision(ctx, tx, glDecision{
			tenant: p.TenantID, actor: p.UserID, project: sp(project), matter: sp(matter),
			operation: "request", outcome: "deny", reason: "escalation_no_approver",
		}); derr != nil {
			return InspectionRequestReceipt{}, derr
		}
		if err := tx.Commit(ctx); err != nil {
			return InspectionRequestReceipt{}, ErrInspectionUnavailable
		}
		return receipt, nil
	}
	digest := inspectionIntentDigest(p.TenantID, project, matter, turns, p.UserID, reviewer, in.Purpose, in.LifetimeSeconds, policyID)
	var reqID string
	if err := tx.QueryRow(ctx, `INSERT INTO inspection_requests
		(tenant_id, project_id, matter_id, sponsor_id, reviewer_id, turn_ids, purpose, lifetime_seconds,
		 intent_digest, sponsor_appointment_id, reviewer_appointment_id, sponsor_authority_generation,
		 reviewer_authority_generation, policy_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id::text`,
		p.TenantID, project, matter, p.UserID, reviewer, turns, in.Purpose, in.LifetimeSeconds,
		digest, sponsorAppt, reviewerAppt, sponsorGen, reviewerGen, policyID).Scan(&reqID); err != nil {
		return receipt, err
	}
	if err := s.insertDecision(ctx, tx, glDecision{
		tenant: p.TenantID, actor: p.UserID, project: sp(project), matter: sp(matter),
		operation: "request", outcome: "allow", reason: "ok", requestID: sp(reqID),
	}); err != nil {
		return receipt, err
	}
	if err := tx.Commit(ctx); err != nil {
		return receipt, ErrInspectionUnavailable
	}
	receipt.RequestID = reqID
	receipt.IntentDigest = hex.EncodeToString(digest)
	return receipt, nil
}

// ApproveInspection approves one pending request with the exact intent
// digest. A retry by the same approver with the same digest returns the
// existing grant receipt unchanged (one grant per request; no renewal).
func (s *Service) ApproveInspection(ctx context.Context, p store.Principal, requestID, expectedDigest string) (InspectionGrantReceipt, error) {
	p, ok := canonP(p)
	reqID, rok := store.CanonicalID(requestID)
	digest, derr := hex.DecodeString(expectedDigest)
	if !ok || !rok || reqID != requestID || derr != nil || len(digest) != 32 {
		return InspectionGrantReceipt{}, ErrInspectionDenied
	}
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return InspectionGrantReceipt{}, ErrInspectionUnavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockTenantRow(ctx, tx, p.TenantID); err != nil {
		return InspectionGrantReceipt{}, err
	}
	deny := func(d glDecision, reason string) (InspectionGrantReceipt, error) {
		d.outcome, d.reason = "deny", reason
		if derr := s.insertDecision(ctx, tx, d); derr != nil {
			return InspectionGrantReceipt{}, derr
		}
		if err := tx.Commit(ctx); err != nil {
			return InspectionGrantReceipt{}, ErrInspectionUnavailable
		}
		return InspectionGrantReceipt{}, ErrInspectionDenied
	}
	req, err := loadInspectionRequest(ctx, tx, p.TenantID, reqID)
	if errors.Is(err, ErrNotFound) {
		return deny(glDecision{tenant: p.TenantID, actor: p.UserID, operation: "approve", requestID: sp(reqID)}, "request_not_found")
	}
	if err != nil {
		return InspectionGrantReceipt{}, err
	}
	base := glDecision{tenant: p.TenantID, actor: p.UserID, project: sp(req.project), matter: sp(req.matter),
		operation: "approve", requestID: sp(req.id)}
	// Existing grant: same approver + exact digest returns the same receipt.
	var exID, exApprover string
	var exExpires time.Time
	exErr := tx.QueryRow(ctx, `SELECT id::text, approver_id::text, expires_at FROM inspection_grants WHERE request_id=$1`, req.id).
		Scan(&exID, &exApprover, &exExpires)
	if exErr == nil {
		switch {
		case exApprover == p.UserID && hex.EncodeToString(req.digest) == expectedDigest:
			_ = tx.Commit(ctx)
			return InspectionGrantReceipt{GrantID: exID, ExpiresAt: exExpires}, nil
		case exApprover != p.UserID:
			return deny(base, "separation_of_duties")
		default:
			return deny(base, "digest_mismatch")
		}
	}
	if !errors.Is(exErr, pgx.ErrNoRows) {
		return InspectionGrantReceipt{}, exErr
	}
	if p.UserID == req.sponsor || p.UserID == req.reviewer {
		return deny(base, "separation_of_duties")
	}
	ownerAppt, live, err := glLiveAppointment(ctx, tx, p.TenantID, req.project, p.UserID, "owner")
	if err != nil {
		return InspectionGrantReceipt{}, err
	}
	approverGen, approverActive, err := glUserState(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return InspectionGrantReceipt{}, err
	}
	if !live || !approverActive {
		return deny(base, "not_owner")
	}
	if hex.EncodeToString(req.digest) != expectedDigest {
		return deny(base, "digest_mismatch")
	}
	// Sponsor and reviewer authority must still match the bound generation
	// and live bound appointments.
	if err := s.glBoundPartyOK(ctx, tx, p.TenantID, req.sponsor, req.sponsorGen, req.sponsorAppt); err != nil {
		if r, ok2 := err.(glDenyReason); ok2 {
			return deny(base, string(r))
		}
		return InspectionGrantReceipt{}, err
	}
	officer, err := glIsOfficer(ctx, tx, p.TenantID, req.sponsor)
	if err != nil {
		return InspectionGrantReceipt{}, err
	}
	if !officer {
		return deny(base, "authority_changed")
	}
	if err := s.glBoundPartyOK(ctx, tx, p.TenantID, req.reviewer, req.reviewerGen, req.reviewerAppt); err != nil {
		if r, ok2 := err.(glDenyReason); ok2 {
			return deny(base, string(r))
		}
		return InspectionGrantReceipt{}, err
	}
	policyLive, err := glPolicyLive(ctx, tx, req.policyID)
	if err != nil {
		return InspectionGrantReceipt{}, err
	}
	if !policyLive {
		return deny(base, "policy_ended")
	}
	var policyMax int64
	if err := tx.QueryRow(ctx, `SELECT max_lifetime_seconds FROM matter_inspection_policies WHERE id=$1`, req.policyID).Scan(&policyMax); err != nil {
		return InspectionGrantReceipt{}, err
	}
	var grantID string
	var expires time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO inspection_grants
		(request_id, approver_id, approver_appointment_id, approver_authority_generation, approved_at, expires_at)
		SELECT $1,$2,$3,$4, b.at, b.at + LEAST($5::bigint, $6::bigint) * interval '1 second'
		FROM (SELECT clock_timestamp() AS at) b RETURNING id::text, expires_at`,
		req.id, p.UserID, ownerAppt, approverGen, req.lifetime, policyMax).Scan(&grantID, &expires); err != nil {
		return InspectionGrantReceipt{}, err
	}
	allow := base
	allow.outcome, allow.reason, allow.grantID = "allow", "ok", sp(grantID)
	if err := s.insertDecision(ctx, tx, allow); err != nil {
		return InspectionGrantReceipt{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return InspectionGrantReceipt{}, ErrInspectionUnavailable
	}
	return InspectionGrantReceipt{GrantID: grantID, ExpiresAt: expires}, nil
}

type glDenyReason string

func (r glDenyReason) Error() string { return string(r) }

func (s *Service) glBoundPartyOK(ctx context.Context, tx pgx.Tx, tenant, user string, boundGen int64, boundAppt string) error {
	gen, active, err := glUserState(ctx, tx, tenant, user)
	if err != nil {
		return err
	}
	if !active || gen != boundGen {
		return glDenyReason("authority_changed")
	}
	live, err := glAppointmentLive(ctx, tx, boundAppt)
	if err != nil {
		return err
	}
	if !live {
		return glDenyReason("appointment_ended")
	}
	return nil
}

// RevokeInspection revokes one grant immediately: a live owner for the
// project, or the request's sponsor. Idempotent.
func (s *Service) RevokeInspection(ctx context.Context, p store.Principal, grantID string) error {
	p, ok := canonP(p)
	gid, gok := store.CanonicalID(grantID)
	if !ok || !gok || gid != grantID {
		return ErrInspectionDenied
	}
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return ErrInspectionUnavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockTenantRow(ctx, tx, p.TenantID); err != nil {
		return err
	}
	s.stageHook("revoke_after_lock")
	deny := func(d glDecision, reason string) error {
		d.outcome, d.reason = "deny", reason
		if derr := s.insertDecision(ctx, tx, d); derr != nil {
			return derr
		}
		if err := tx.Commit(ctx); err != nil {
			return ErrInspectionUnavailable
		}
		return ErrInspectionDenied
	}
	var req glRequestRow
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT g.id::text, g.revoked_at, r.id, r.project_id::text, r.matter_id::text,
		r.sponsor_id::text, r.reviewer_id::text, r.turn_ids::text[], r.purpose, r.lifetime_seconds, r.intent_digest,
		r.sponsor_appointment_id::text, r.reviewer_appointment_id::text, r.policy_id::text,
		r.sponsor_authority_generation, r.reviewer_authority_generation
		FROM inspection_grants g JOIN inspection_requests r ON r.id=g.request_id
		WHERE r.tenant_id=$1 AND g.id=$2`, p.TenantID, gid).Scan(
		&gid, &revokedAt, &req.id, &req.project, &req.matter, &req.sponsor, &req.reviewer, &req.turnIDs,
		&req.purpose, &req.lifetime, &req.digest, &req.sponsorAppt, &req.reviewerAppt, &req.policyID,
		&req.sponsorGen, &req.reviewerGen)
	if errors.Is(err, pgx.ErrNoRows) {
		return deny(glDecision{tenant: p.TenantID, actor: p.UserID, operation: "revoke", grantID: sp(gid)}, "grant_not_found")
	}
	if err != nil {
		return err
	}
	base := glDecision{tenant: p.TenantID, actor: p.UserID, project: sp(req.project), matter: sp(req.matter),
		operation: "revoke", requestID: sp(req.id), grantID: sp(gid)}
	authorized := false
	if p.UserID == req.sponsor {
		_, active, err := glUserState(ctx, tx, p.TenantID, p.UserID)
		if err != nil {
			return err
		}
		authorized = active
	} else {
		_, live, err := glLiveAppointment(ctx, tx, p.TenantID, req.project, p.UserID, "owner")
		if err != nil {
			return err
		}
		if live {
			_, active, err := glUserState(ctx, tx, p.TenantID, p.UserID)
			if err != nil {
				return err
			}
			authorized = active
		}
	}
	if !authorized {
		return deny(base, "not_owner")
	}
	if revokedAt != nil {
		return tx.Commit(ctx) // idempotent no-op
	}
	tag, err := tx.Exec(ctx, `UPDATE inspection_grants SET revoked_at=clock_timestamp(), revoked_by=$1
		WHERE id=$2 AND revoked_at IS NULL`, p.UserID, gid)
	if err != nil {
		return ErrInspectionUnavailable
	}
	if tag.RowsAffected() != 1 {
		return tx.Commit(ctx)
	}
	allow := base
	allow.outcome, allow.reason = "allow", "ok"
	if err := s.insertDecision(ctx, tx, allow); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrInspectionUnavailable
	}
	return nil
}

func effectiveHeld(holds []*Hold, matterID, custodianID string, recordedAt time.Time) bool {
	for _, h := range holds {
		if h.State == HoldEffective && Matches(h, matterID, custodianID, recordedAt) {
			return true
		}
	}
	return false
}

// AuthorizeInspectionUse runs the full use-time recheck for one grant under
// the tenant fence and commits the decision before returning nil. The caller
// (HTTP handler) loads and sends bytes only after this returns nil.
func (s *Service) AuthorizeInspectionUse(ctx context.Context, p store.Principal, grantID, turnID, objectSHA string, referenced []string) error {
	p, ok := canonP(p)
	gid, gok := store.CanonicalID(grantID)
	turn, tok := store.CanonicalID(turnID)
	if !ok || !gok || gid != grantID || !tok {
		return ErrInspectionDenied
	}
	operation := "use_events"
	if objectSHA != "" {
		operation = "use_object"
	}
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return ErrInspectionUnavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockTenantRow(ctx, tx, p.TenantID); err != nil {
		return err
	}
	deny := func(d glDecision, reason string) error {
		d.outcome, d.reason = "deny", reason
		if derr := s.insertDecision(ctx, tx, d); derr != nil {
			return derr
		}
		if err := tx.Commit(ctx); err != nil {
			return ErrInspectionUnavailable
		}
		return ErrInspectionDenied
	}
	var g glGrantRow
	err = tx.QueryRow(ctx, `SELECT g.id::text, g.request_id::text, g.approver_id::text, g.approver_appointment_id::text,
		g.approver_authority_generation, g.approved_at, g.expires_at, g.revoked_at,
		r.project_id::text, r.matter_id::text, r.sponsor_id::text, r.reviewer_id::text, r.turn_ids::text[],
		r.purpose, r.lifetime_seconds, r.intent_digest, r.sponsor_appointment_id::text, r.reviewer_appointment_id::text,
		r.policy_id::text, r.sponsor_authority_generation, r.reviewer_authority_generation, r.id::text
		FROM inspection_grants g JOIN inspection_requests r ON r.id=g.request_id
		WHERE r.tenant_id=$1 AND g.id=$2`, p.TenantID, gid).Scan(
		&g.id, &g.requestID, &g.approver, &g.approverAppt, &g.approverGen, &g.approvedAt, &g.expiresAt, &g.revokedAt,
		&g.req.project, &g.req.matter, &g.req.sponsor, &g.req.reviewer, &g.req.turnIDs, &g.req.purpose, &g.req.lifetime,
		&g.req.digest, &g.req.sponsorAppt, &g.req.reviewerAppt, &g.req.policyID, &g.req.sponsorGen, &g.req.reviewerGen, &g.req.id)
	early := glDecision{tenant: p.TenantID, actor: p.UserID, operation: operation, grantID: sp(gid), turnID: sp(turn)}
	if objectSHA != "" {
		early.objectSHA = sp(objectSHA)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return deny(early, "grant_not_found")
	}
	if err != nil {
		return err
	}
	base := early
	base.project, base.matter, base.requestID = sp(g.req.project), sp(g.req.matter), sp(g.req.id)
	if p.UserID != g.req.reviewer {
		return deny(base, "not_reviewer")
	}
	if g.revokedAt != nil {
		return deny(base, "grant_revoked")
	}
	var live bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() < $1`, g.expiresAt).Scan(&live); err != nil {
		return err
	}
	if !live {
		return deny(base, "grant_expired")
	}
	// Authority generations and live bound appointments for all three parties.
	parties := []struct {
		user, appt string
		gen        int64
	}{
		{g.req.sponsor, g.req.sponsorAppt, g.req.sponsorGen},
		{g.req.reviewer, g.req.reviewerAppt, g.req.reviewerGen},
		{g.approver, g.approverAppt, g.approverGen},
	}
	for _, party := range parties {
		gen, active, err := glUserState(ctx, tx, p.TenantID, party.user)
		if err != nil {
			return err
		}
		if !active || gen != party.gen {
			return deny(base, "authority_changed")
		}
		apptLive, err := glAppointmentLive(ctx, tx, party.appt)
		if err != nil {
			return err
		}
		if !apptLive {
			return deny(base, "appointment_ended")
		}
	}
	policyLive, err := glPolicyLive(ctx, tx, g.req.policyID)
	if err != nil {
		return err
	}
	if !policyLive {
		return deny(base, "policy_ended")
	}
	var mapped string
	qerr := tx.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, p.TenantID, g.req.project).Scan(&mapped)
	if errors.Is(qerr, pgx.ErrNoRows) || (qerr == nil && mapped != g.req.matter) {
		return deny(base, "project_mismatch")
	}
	if qerr != nil {
		return qerr
	}
	if !slices.Contains(g.req.turnIDs, turn) {
		return deny(base, "turn_not_in_grant")
	}
	_, found, err := s.Store.itemOf(ctx, tx, p.TenantID, turn)
	if err != nil {
		return err
	}
	if !found {
		return deny(base, "item_unavailable")
	}
	it, _, _ := s.Store.itemOf(ctx, tx, p.TenantID, turn)
	if it.ProjectID != g.req.project || it.MatterID != g.req.matter {
		return deny(base, "project_mismatch")
	}
	if it.State != ItemActive || it.TombstonedAt != nil {
		return deny(base, "item_unavailable")
	}
	holds, err := ActiveHolds(ctx, tx, p.TenantID, it.MatterID)
	if err != nil {
		return err
	}
	if !effectiveHeld(holds, it.MatterID, it.CustodianID, it.RecordedAt) {
		return deny(base, "hold_not_effective")
	}
	if objectSHA != "" && !slices.Contains(referenced, objectSHA) {
		return deny(base, "object_unreferenced")
	}
	allow := base
	allow.outcome, allow.reason = "allow", "ok"
	written, err := s.insertDecisionIfLive(ctx, tx, allow, g.expiresAt)
	if err != nil {
		return err
	}
	if !written {
		return deny(base, "grant_expired")
	}
	s.stageHook("use_after_decision_insert")
	if err := tx.Commit(ctx); err != nil {
		return ErrInspectionUnavailable
	}
	return nil
}

// AuthorizeLegacyContent is the D-GL-4 hardened legacy content gate for
// non-protected tenants, and the protected-profile refusal for protected
// tenants. It commits its decision before the handler loads any bytes.
func (s *Service) AuthorizeLegacyContent(ctx context.Context, p store.Principal, turnID, operation, objectSHA string, referenced []string) (Item, error) {
	p, ok := canonP(p)
	turn, tok := store.CanonicalID(turnID)
	if !ok || !tok {
		return Item{}, ErrNotFound
	}
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return Item{}, ErrInspectionUnavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockTenantRow(ctx, tx, p.TenantID); err != nil {
		if errors.Is(err, ErrInspectionDenied) {
			return Item{}, ErrNotFound
		}
		return Item{}, err
	}
	deny := func(reason string, sentinel error) (Item, error) {
		if derr := s.insertDecision(ctx, tx, glDecision{
			tenant: p.TenantID, actor: p.UserID, operation: operation, outcome: "deny", reason: reason,
			turnID: sp(turn), objectSHA: nullStr(objectSHA),
		}); derr != nil {
			return Item{}, derr
		}
		if err := tx.Commit(ctx); err != nil {
			return Item{}, ErrInspectionUnavailable
		}
		return Item{}, sentinel
	}
	officer, err := glIsOfficer(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return Item{}, err
	}
	if !officer {
		return Item{}, ErrLegacyContentDenied
	}
	protected, err := glProtected(ctx, tx, p.TenantID)
	if err != nil {
		return Item{}, err
	}
	if protected {
		return deny("protected_profile", ErrProtectedProfile)
	}
	it, found, err := s.Store.itemOf(ctx, tx, p.TenantID, turn)
	if err != nil {
		return Item{}, err
	}
	if !found {
		return Item{}, ErrNotFound
	}
	if it.State == ItemPurging || it.State == ItemDisposed {
		return deny("item_unavailable", ErrLegacyContentDenied)
	}
	holds, err := ActiveHolds(ctx, tx, p.TenantID, it.MatterID)
	if err != nil {
		return Item{}, err
	}
	if !effectiveHeld(holds, it.MatterID, it.CustodianID, it.RecordedAt) {
		return deny("hold_not_effective", ErrLegacyContentDenied)
	}
	if objectSHA != "" && !slices.Contains(referenced, objectSHA) {
		return deny("object_unreferenced", ErrLegacyContentDenied)
	}
	if err := s.insertDecision(ctx, tx, glDecision{
		tenant: p.TenantID, actor: p.UserID, project: sp(it.ProjectID), matter: sp(it.MatterID),
		operation: operation, outcome: "allow", reason: "ok", turnID: sp(turn), objectSHA: nullStr(objectSHA),
	}); err != nil {
		return Item{}, err
	}
	s.stageHook("legacy_after_decision_insert")
	if err := tx.Commit(ctx); err != nil {
		return Item{}, ErrInspectionUnavailable
	}
	return it, nil
}

func nullStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
