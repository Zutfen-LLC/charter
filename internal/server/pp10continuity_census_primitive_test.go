//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

func TestPP10GoverningImagePrimitive(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	req := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 60)
	grant := readApprove(t, fx.http, "erin", req)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	tx, err := fx.http.e.st.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var pos, ack uint64
	var ackDigest []byte
	if err := tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack, &ackDigest); err != nil {
		t.Fatal(err)
	}
	var expected authority.Digest
	matched := false
	for _, r := range chain {
		if r.Position == ack && ack > 0 {
			if !bytes.Equal(r.Digest[:], ackDigest) {
				t.Fatal("ack not bound to chain")
			}
			expected = r.GoverningDigest
			matched = true
		}
	}
	if !matched || pos != ack {
		t.Fatal("no exact acknowledged image")
	}
	lines, err := records.VerifiedGoverningImage(ctx, tx, tenant, &expected)
	if err != nil {
		t.Fatal(err)
	}
	again, err := records.VerifiedGoverningImage(ctx, tx, tenant, &expected)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteString("pp10-governing-v1\x00")
	b.WriteString(tenant)
	b.WriteByte(0)
	foundGrant, foundRequest := false, false
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
		if strings.HasPrefix(line, "read_grant:") && strings.Contains(line, grant.ID) {
			foundGrant = true
		}
		if strings.HasPrefix(line, "read_approved_request:") && strings.Contains(line, req.ID) {
			foundRequest = true
		}
	}
	if !foundGrant || !foundRequest {
		t.Fatal("approved lifecycle request/grant missing")
	}
	if sum := sha256.Sum256(b.Bytes()); sum != expected {
		t.Fatal("canonical independently framed digest mismatch")
	}
	if !reflect.DeepEqual(lines, again) {
		t.Fatal("row stream not deterministic")
	}
	t.Logf("verified synthetic image digest=%x rows=%d", expected, len(lines))
	original, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil || original != expected {
		t.Fatal("unchanged GoverningDigest mismatch", err)
	}
	if got, err := records.VerifiedGoverningImage(ctx, tx, tenant, nil); err == nil || got != nil {
		t.Fatal("absent expected digest accepted")
	}
	wrong := expected
	wrong[0] ^= 1
	if got, err := records.VerifiedGoverningImage(ctx, tx, tenant, &wrong); err == nil || got != nil {
		t.Fatal("mismatched expected digest accepted")
	}
}
