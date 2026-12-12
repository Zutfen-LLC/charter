package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

// GL-a (#33): ordinary protected-profile inspection-grant HTTP surface
// (docs/pp10-inspection-grants.md). Authentication is the standard Auth
// wrapper; authorization (sponsor/owner/reviewer appointments, generations,
// effective hold, decision commit) is enforced in the records service under
// the tenant fence before any bytes are loaded or sent.

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// inspectionFail maps grant-service errors to the packet's responses:
// unknown/foreign/unauthorized are one 404; unavailable authority or a
// failed decision append is a sanitized 503; legacy denials keep the
// pre-existing 403 (protected-profile legacy refusal is 404).
func (a *Auth) inspectionFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, records.ErrProtectedProfile):
		deny(w, http.StatusNotFound, "not found")
	case errors.Is(err, records.ErrLegacyContentDenied):
		deny(w, http.StatusForbidden, "evidence content requires a held item")
	case errors.Is(err, records.ErrInspectionDenied), errors.Is(err, records.ErrNotFound):
		deny(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrNotFound):
		deny(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrForbidden):
		deny(w, http.StatusNotFound, "not found")
	default:
		a.Logf("internal: %v", err)
		deny(w, http.StatusServiceUnavailable, "unavailable")
	}
}

func normalizeObjectSHA(raw string) string {
	s := strings.TrimSpace(pathTail(raw))
	s = strings.TrimPrefix(s, "sha256:")
	return "sha256:" + strings.ToLower(s)
}

type inspectionRequestBody struct {
	ProjectID       string   `json:"project_id"`
	MatterID        string   `json:"matter_id"`
	ReviewerID      string   `json:"reviewer_id"`
	Purpose         string   `json:"purpose"`
	TurnIDs         []string `json:"turn_ids"`
	LifetimeSeconds int64    `json:"lifetime_seconds"`
}

func (a *Auth) createInspectionRequest(w http.ResponseWriter, r *http.Request, p store.Principal) {
	noStore(w)
	var req inspectionRequestBody
	if err := a.decode(r, &req); err != nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	receipt, err := a.Records.RequestInspection(r.Context(), p, records.InspectionRequestInput{
		ProjectID: req.ProjectID, MatterID: req.MatterID, ReviewerID: req.ReviewerID,
		Purpose: req.Purpose, TurnIDs: req.TurnIDs, LifetimeSeconds: req.LifetimeSeconds,
	})
	if err != nil {
		a.inspectionFail(w, err)
		return
	}
	if receipt.Escalation != "" {
		writeJSON(w, http.StatusOK, receipt)
		return
	}
	writeJSON(w, http.StatusCreated, receipt)
}

func (a *Auth) approveInspection(w http.ResponseWriter, r *http.Request, p store.Principal) {
	noStore(w)
	var req struct {
		IntentDigest string `json:"intent_digest"`
	}
	if err := a.decode(r, &req); err != nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	receipt, err := a.Records.ApproveInspection(r.Context(), p, r.PathValue("id"), req.IntentDigest)
	if err != nil {
		a.inspectionFail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, receipt)
}

func (a *Auth) revokeInspection(w http.ResponseWriter, r *http.Request, p store.Principal) {
	noStore(w)
	if err := a.Records.RevokeInspection(r.Context(), p, r.PathValue("id")); err != nil {
		a.inspectionFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) useInspectionEvents(w http.ResponseWriter, r *http.Request, p store.Principal) {
	noStore(w)
	if a.Evidence == nil || a.Evidence.Backend == nil {
		deny(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if err := a.Records.AuthorizeInspectionUse(r.Context(), p, r.PathValue("id"), r.PathValue("turn"), "", nil); err != nil {
		a.inspectionFail(w, err)
		return
	}
	events, err := a.Evidence.Backend.Load(r.Context(), p.TenantID, r.PathValue("turn"))
	if err != nil {
		a.inspectionFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (a *Auth) useInspectionObject(w http.ResponseWriter, r *http.Request, p store.Principal) {
	noStore(w)
	if a.Evidence == nil || a.Evidence.Backend == nil {
		deny(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	sha := normalizeObjectSHA(r.PathValue("sha"))
	// Reference binding is computed from the turn's events, which are loaded
	// (never sent) before the decision transaction runs.
	var referenced []string
	if evs, err := a.Evidence.Backend.Load(r.Context(), p.TenantID, r.PathValue("turn")); err == nil {
		referenced = evidence.ReferencedObjectSHAs(evs)
	}
	if err := a.Records.AuthorizeInspectionUse(r.Context(), p, r.PathValue("id"), r.PathValue("turn"), sha, referenced); err != nil {
		a.inspectionFail(w, err)
		return
	}
	data, err := a.Evidence.Backend.Object(r.Context(), p.TenantID, sha)
	if err != nil {
		a.inspectionFail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}
