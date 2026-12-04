// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"
	"encoding/json"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

type cursorAuthorityContextKey struct{}

func withCursorAuthority(ctx context.Context, head authority.HeadInfo) context.Context {
	return context.WithValue(ctx, cursorAuthorityContextKey{}, head)
}

// cursorAuthorityBinding preserves ungated historical cursor bytes. Gated
// continuations bind the exact head verified inside this release transaction;
// even an unpositioned intent/cancel invalidates the old continuation.
func cursorAuthorityBinding(ctx context.Context, binding []byte) ([]byte, error) {
	head, ok := ctx.Value(cursorAuthorityContextKey{}).(authority.HeadInfo)
	if !ok {
		return binding, nil
	}
	return json.Marshal([]any{"pp10-read-current-head-v1", binding, head.GenesisDigest, head.SlotHead, head.AuthorityHead, head.AuthorityHeadDigest})
}
