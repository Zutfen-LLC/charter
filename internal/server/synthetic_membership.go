package server

import (
	"net/http"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

func mountSyntheticMembership(mux *http.ServeMux, a *Auth, s *records.SyntheticMembership) {
	const base = "/v1/synthetic/membership/"
	a.route(mux, "POST "+base+"requests", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		var in records.SyntheticMembershipIntent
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
	a.route(mux, "POST "+base+"requests/{id}/approve", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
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
	a.route(mux, "POST "+base+"grants/{id}/revoke", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		if err := s.Revoke(r.Context(), p, r.PathValue("id")); err != nil {
			syntheticError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	a.route(mux, "GET "+base+"projects/{project}/grants/{id}/{operation}", func(w http.ResponseWriter, r *http.Request, p store.Principal) {
		if r.Method != http.MethodGet {
			deny(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		out, err := s.Workspace(r.Context(), p, r.PathValue("project"), r.PathValue("id"), r.PathValue("operation"))
		if err != nil {
			syntheticError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
}
