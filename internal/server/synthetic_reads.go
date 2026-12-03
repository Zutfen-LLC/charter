package server

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

const protectedReadsBase = "/v1/synthetic/protected-reads/"

func mountSyntheticProtectedReads(mux *http.ServeMux, a *Auth, s *records.SyntheticProtectedReads) {
	a.route(mux, "POST "+protectedReadsBase+"requests", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in records.SyntheticReadIntent
		if !syntheticDecode(w, r, &in) {
			return
		}
		out, err := s.Request(r.Context(), p, in)
		if err != nil {
			syntheticError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})
	a.route(mux, "POST "+protectedReadsBase+"requests/{id}/approve", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in struct {
			Digest string `json:"intent_digest"`
		}
		if !syntheticDecode(w, r, &in) {
			return
		}
		out, err := s.Approve(r.Context(), p, r.PathValue("id"), in.Digest)
		if err != nil {
			syntheticError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})
	a.route(mux, "POST "+protectedReadsBase+"grants/{id}/revoke", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		if err := s.Revoke(r.Context(), p, r.PathValue("id")); err != nil {
			syntheticError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, projection := range []string{records.ProjectionLifecycle, records.ProjectionAudit} {
		a.route(mux, "GET "+protectedReadsBase+"grants/{id}/"+projection, func(w http.ResponseWriter, r *http.Request, p store.Principal) {
			if r.Method != http.MethodGet {
				deny(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			q, ok := syntheticReadQuery(r, projection)
			if !ok {
				syntheticError(w, records.ErrNotFound)
				return
			}
			out, err := s.Read(r.Context(), p, q)
			if err != nil {
				syntheticError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}
}

func syntheticReadQuery(r *http.Request, projection string) (records.SyntheticReadQuery, bool) {
	q := records.SyntheticReadQuery{Grant: r.PathValue("id"), Projection: projection, Limit: 20}
	if len(r.URL.RawQuery) > 512 {
		return q, false
	}
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return q, false
	}
	for key, values := range v {
		if len(values) != 1 || values[0] == "" {
			return q, false
		}
		switch key {
		case "project_id":
			q.Project = values[0]
		case "matter_id":
			q.Matter = values[0]
		case "state":
			q.State = values[0]
		case "outcome":
			q.Outcome = values[0]
		case "cursor":
			q.Cursor = values[0]
		case "limit":
			q.Limit, err = strconv.Atoi(values[0])
			if err != nil || strconv.Itoa(q.Limit) != values[0] {
				return q, false
			}
		default:
			return q, false
		}
	}
	return q, true
}
