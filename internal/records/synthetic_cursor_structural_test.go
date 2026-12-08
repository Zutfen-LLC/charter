// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

// These are isolated codec controls with synthetic head values, not a gate or
// physical recovery qualification. The caller is responsible for gate proof.
// Alongside the AEAD counts they pin the per-stage counters (decoder entry,
// structural refusal) that the physical Q-07 row reads on its serving store,
// so a structural refusal is distinguishable from "never decoded" and from
// an actual key consultation.
func TestStructuralCursorControls(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	s := &SyntheticProtectedReads{cursor: aead}
	old := authority.HeadInfo{SlotHead: 4, AuthorityHead: 2}
	current := old
	current.SlotHead++
	oldCtx := withCursorAuthority(context.Background(), old)
	currentCtx := withCursorAuthority(context.Background(), current)
	oldBinding, err := cursorAuthorityBinding(oldCtx, []byte("fixed-query"))
	if err != nil {
		t.Fatal(err)
	}
	currentBinding, err := cursorAuthorityBinding(currentCtx, []byte("fixed-query"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ projection, last string }{{ProjectionAudit, "10"}, {ProjectionLifecycle, "00112233-4455-6677-8899-aabbccddeeff"}} {
		t.Run(tc.projection, func(t *testing.T) {
			base := s.CursorProcessingCounts()
			token, err := s.nextCursor(oldCtx, tc.projection, tc.last, oldBinding)
			if err != nil {
				t.Fatal(err)
			}
			if !(SyntheticReadQuery{Projection: tc.projection, Limit: 1, Cursor: token}).valid() {
				t.Fatal("minted token exceeds validator")
			}
			got, err := s.readCursor(oldCtx, tc.projection, token, oldBinding)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.last
			if tc.projection == ProjectionLifecycle {
				want = "00112233445566778899aabbccddeeff"
			}
			if got != want {
				t.Fatalf("got %q", got)
			}
			stages := s.CursorProcessingCounts()
			if stages.Seals != base.Seals+1 || stages.Opens != base.Opens+1 || stages.DecoderEntries != base.DecoderEntries+1 || stages.StructuralRefusals != base.StructuralRefusals || stages.ReadEntries != base.ReadEntries {
				t.Fatalf("stage deltas after mint/use (seal, then decode+open): %+v base=%+v", stages, base)
			}
			var stage CursorProcessingCounts
			before, _ := s.CursorOperationCounts()
			if _, err := s.readCursor(currentCtx, tc.projection, token, currentBinding); err == nil {
				t.Fatal("old head accepted")
			}
			after, _ := s.CursorOperationCounts()
			if after != before {
				t.Fatal("old head consulted AEAD")
			}
			if stage = s.CursorProcessingCounts(); stage.DecoderEntries != stages.DecoderEntries+1 || stage.StructuralRefusals != stages.StructuralRefusals+1 || stage.Opens != stages.Opens {
				t.Fatalf("old head was not a counted structural refusal: %+v", stage)
			}
			stages = stage
			raw, err := base64.RawURLEncoding.DecodeString(token)
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)-1] ^= 1
			tampered := base64.RawURLEncoding.EncodeToString(raw)
			before, _ = s.CursorOperationCounts()
			if _, err := s.readCursor(oldCtx, tc.projection, tampered, oldBinding); err == nil {
				t.Fatal("tampered ciphertext accepted")
			}
			after, _ = s.CursorOperationCounts()
			if after != before+1 {
				t.Fatal("same-head ciphertext did not reach AEAD")
			}
			if stage = s.CursorProcessingCounts(); stage.DecoderEntries != stages.DecoderEntries+1 || stage.StructuralRefusals != stages.StructuralRefusals || stage.Opens != stages.Opens+1 {
				t.Fatalf("same-head tamper must pass structure and consult the key: %+v", stage)
			}
			stages = stage
			if _, err := s.readCursor(oldCtx, tc.projection, token, []byte("wrong binding")); err == nil {
				t.Fatal("wrong authenticated scope accepted")
			}
			plain := context.Background()
			ungated, err := s.nextCursor(plain, tc.projection, tc.last, []byte("legacy"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.readCursor(plain, tc.projection, ungated, []byte("legacy")); err != nil {
				t.Fatal(err)
			}
			before, _ = s.CursorOperationCounts()
			for _, x := range []struct {
				ctx     context.Context
				token   string
				binding []byte
			}{{oldCtx, ungated, oldBinding}, {plain, token, []byte("legacy")}, {oldCtx, "!", oldBinding}, {oldCtx, token[:len(token)-1], oldBinding}} {
				if _, err := s.readCursor(x.ctx, tc.projection, x.token, x.binding); err == nil {
					t.Fatal("malformed or cross-mode token accepted")
				}
			}
			after, _ = s.CursorOperationCounts()
			if after != before {
				t.Fatal("malformed or cross-mode token consulted AEAD")
			}
			// Decoded since `stages`: the wrong-binding read (key consulted,
			// refused), the successful ungated read, then the four malformed or
			// cross-mode inputs — each a counted decoder entry refused before
			// the key.
			if stage = s.CursorProcessingCounts(); stage.DecoderEntries != stages.DecoderEntries+6 || stage.StructuralRefusals != stages.StructuralRefusals+4 || stage.Opens != stages.Opens+2 || stage.Seals != stages.Seals+1 {
				t.Fatalf("stage counters after wrong-binding, ungated and malformed inputs: %+v", stage)
			}
		})
	}
}
