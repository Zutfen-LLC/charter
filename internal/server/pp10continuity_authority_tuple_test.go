//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import "testing"

func TestPP10MembershipAllowAuthorityTuple(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	g := f.grant(t, f.propose(t))
	s := pp10Surface{"M", membershipReadPath(f.e.p1, g.ID), g.ID, "synthetic_membership_audit", "use", "id"}
	h, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pp10SurfaceRead(t, fx, s, 200)
	var bound bool
	err = f.e.st.DB.QueryRow(f.ctx, `SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$4 AND to_jsonb(a)->>'authority_digest'=$5,false) FROM synthetic_membership_audit a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action='use' AND outcome='allow' ORDER BY id DESC LIMIT 1`, f.e.tenant, f.e.users["alice"], g.ID, h.AuthorityHead, "\\x"+h.AuthorityHeadDigest.String()).Scan(&bound)
	if err != nil {
		t.Fatal(err)
	}
	if !bound {
		t.Fatal("D-13 committed allow lacks its exact governing authority tuple")
	}
}
