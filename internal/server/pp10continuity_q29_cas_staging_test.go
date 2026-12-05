//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"net/http"
	"sync"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

type pp10CASRoleKey struct{}

// Complete both real producers' authenticated pre-append reads before either
// constructs its append proof. Release the winner read first, then the loser
// only after the winner append is parked. This keeps one nonce stream in wire
// order without editing/re-signing any request or weakening the actual CAS.
// The accepted producer paths end in Admission's second Head and Handoff's
// governing-verification Chain respectively; a changed path fails the barrier.
type pp10CASReadStage struct {
	base    http.RoundTripper
	ready   chan authority.Kind
	release map[authority.Kind]chan struct{}
	mu      sync.Mutex
	heads   map[authority.Kind]int
	staged  map[authority.Kind]bool
}

func (s *pp10CASReadStage) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := s.base.RoundTrip(req)
	if err != nil || response == nil || response.StatusCode != http.StatusOK {
		return response, err
	}
	role, _ := req.Context().Value(pp10CASRoleKey{}).(authority.Kind)
	if role != authority.KindRecoveryAdmission && role != authority.KindLineageFence {
		return response, nil
	}
	s.mu.Lock()
	if req.URL.Path == "/head" {
		s.heads[role]++
	}
	lastRead := (role == authority.KindRecoveryAdmission && req.URL.Path == "/head" && s.heads[role] == 2) || (role == authority.KindLineageFence && req.URL.Path == "/chain")
	pause := lastRead && !s.staged[role]
	if pause {
		s.staged[role] = true
	}
	s.mu.Unlock()
	if !pause {
		return response, nil
	}
	s.ready <- role
	select {
	case <-s.release[role]:
		return response, nil
	case <-req.Context().Done():
		_ = response.Body.Close()
		return nil, req.Context().Err()
	}
}
