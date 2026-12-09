package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NewSyntheticInspection mounts only disposable synthetic routes. It
// is deliberately not an option for the ordinary or historical server and
// is not selectable through request data, an environment variable, or a CLI.
func NewSyntheticInspection(ctx context.Context, verifier *oidc.Verifier, identityDB *pgxpool.Pool, service *records.Service, readback records.SyntheticReadback) (http.Handler, error) {
	return newSyntheticServer(ctx, verifier, identityDB, service, readback, false, nil)
}

// NewSyntheticProtectedReads explicitly composes the disposable P05 profile.
// It is not selectable through request data, configuration or the CLI.
func NewSyntheticProtectedReads(ctx context.Context, verifier *oidc.Verifier, identityDB *pgxpool.Pool, service *records.Service, readback records.SyntheticReadback) (http.Handler, error) {
	return newSyntheticServer(ctx, verifier, identityDB, service, readback, true, nil)
}

// NewSyntheticProtectedReadsGated composes the P05 profile with the
// protected-read continuity gate (I-3/I-5). The AC must be reachable with
// the pinned genesis at construction or the composition refuses outright
// (composition-startup-refusal semantics, §10). Like the ungated profile it
// is not selectable through request data, configuration or the CLI.
func NewSyntheticProtectedReadsGated(ctx context.Context, verifier *oidc.Verifier, identityDB *pgxpool.Pool, service *records.Service, readback records.SyntheticReadback, gate *records.AuthorityGate) (http.Handler, error) {
	if gate == nil {
		return nil, records.ErrSyntheticUnavailable
	}
	return newSyntheticServer(ctx, verifier, identityDB, service, readback, true, gate)
}

func newSyntheticServer(ctx context.Context, verifier *oidc.Verifier, identityDB *pgxpool.Pool, service *records.Service, readback records.SyntheticReadback, protectedReads bool, gate *records.AuthorityGate) (http.Handler, error) {
	var inspection *records.SyntheticInspection
	var err error
	if gate != nil {
		inspection, err = records.NewGatedSyntheticInspectionStore(ctx, service, readback, gate)
	} else {
		inspection, err = records.NewSyntheticInspectionStore(service, readback)
	}
	if err != nil || verifier == nil {
		return nil, records.ErrSyntheticUnavailable
	}
	var membership bool
	var reads *records.SyntheticProtectedReads
	if protectedReads {
		reads, err = records.NewSyntheticProtectedReadStore(ctx, inspection, identityDB)
		membership = true
	} else {
		membership, err = records.CheckSyntheticComposition(ctx, service.Store.DB, identityDB)
	}
	if err != nil {
		return nil, fmt.Errorf("%w (composition check: %v)", records.ErrSyntheticUnavailable, err)
	}
	if err := records.CheckSyntheticPolicySeed(ctx, service.Store.DB); err != nil {
		return nil, fmt.Errorf("%w (policy seed: %v)", records.ErrSyntheticUnavailable, err)
	}
	a := &Auth{Verifier: verifier, Store: &store.Store{DB: identityDB}, Logf: func(string, ...any) {}}
	return syntheticInspectionMux(a, service, inspection, membership, reads), nil
}

func syntheticInspectionMux(a *Auth, service *records.Service, inspection *records.SyntheticInspection, membership bool, reads *records.SyntheticProtectedReads) http.Handler {
	mux := http.NewServeMux()
	if membership {
		mountSyntheticMembership(mux, a, records.NewSyntheticMembershipStore(inspection))
	}
	if reads != nil {
		mountSyntheticProtectedReads(mux, a, reads)
	}
	a.route(mux, "POST /v1/synthetic/holds", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in holdRequest
		if !syntheticDecode(w, r, &in) {
			return
		}
		ws, e1 := parseWindow(in.WindowStart)
		we, e2 := parseWindow(in.WindowEnd)
		if e1 != nil || e2 != nil || (ws != nil && we != nil && !we.After(*ws)) {
			syntheticError(w, records.ErrNotFound)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		h, err := service.PlaceSynthetic(ctx, p, records.Scope{MatterID: in.MatterID, CustodianIDs: in.CustodianIDs, WindowStart: ws, WindowEnd: we},
			in.Reason, r.Header.Get("Idempotency-Key"))
		if h == nil || !records.Applies(h.State) || (err != nil && !errors.Is(err, records.ErrRetry)) {
			syntheticError(w, err)
			return
		}
		status := http.StatusAccepted
		if err == nil && h.State == records.HoldEffective {
			status = http.StatusOK
		}
		writeJSON(w, status, map[string]string{"hold_id": h.ID, "state": h.State})
	})
	a.route(mux, "POST /v1/synthetic/inspection/requests", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in records.SyntheticRequest
		if !syntheticDecode(w, r, &in) {
			return
		}
		result, err := inspection.Request(r.Context(), p, in)
		if err != nil {
			syntheticError(w, err)
			return
		}
		status := http.StatusCreated
		if result.Escalation != "" {
			status = http.StatusConflict
		}
		writeJSON(w, status, result)
	})
	a.route(mux, "POST /v1/synthetic/inspection/requests/{id}/approve", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in struct {
			Digest string `json:"selection_digest"`
		}
		if !syntheticDecode(w, r, &in) {
			return
		}
		result, err := inspection.Approve(r.Context(), p, r.PathValue("id"), in.Digest)
		if err != nil {
			syntheticError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, result)
	})
	a.route(mux, "GET /v1/synthetic/inspection/grants/{id}/events", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		if r.Method != http.MethodGet {
			deny(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		data, err := inspection.Inspect(r.Context(), p, r.PathValue("id"))
		if err != nil {
			syntheticError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	a.route(mux, "POST /v1/synthetic/inspection/grants/{id}/revoke", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		if err := inspection.Revoke(r.Context(), p, r.PathValue("id")); err != nil {
			syntheticError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.route(mux, "PUT /v1/synthetic/matters/{matter}/inspection-policy", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in struct {
			records.SyntheticPolicy
			Prior int64 `json:"prior_revision"`
		}
		if !syntheticDecode(w, r, &in) {
			return
		}
		revision, err := inspection.EditPolicy(r.Context(), p, r.PathValue("matter"), in.Prior, in.SyntheticPolicy)
		if err != nil {
			syntheticError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int64{"revision": revision})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func syntheticDecode(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		deny(w, http.StatusBadRequest, "invalid request")
		return false
	}
	return true
}

func syntheticError(w http.ResponseWriter, err error) {
	if errors.Is(err, records.ErrNotFound) || errors.Is(err, records.ErrForbidden) || errors.Is(err, records.ErrConflict) {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	if syntheticErrorDetail != nil {
		syntheticErrorDetail(err)
	}
	deny(w, http.StatusServiceUnavailable, "unavailable")
}

// syntheticErrorDetail is a test-only diagnostic hook (PP10_DEBUG) that
// surfaces the underlying error behind the sanitized 503.
var syntheticErrorDetail func(err error)
