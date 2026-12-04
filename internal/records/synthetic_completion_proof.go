// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
)

// VerifyCommittedCompletionHistory exposes the gate's exact C8 verifier to the
// trusted recovery service for historical exact-lookup readback. It grants no
// release or mutation authority and must run under the caller's tenant fence.
func VerifyCommittedCompletionHistory(ctx context.Context, tx pgx.Tx, tenant string, chain []authority.Record, head authority.HeadInfo) error {
	markers, err := readAuthorityMarkers(ctx, tx, tenant)
	if err != nil {
		return err
	}
	return verifyCompletionLedger(ctx, tx, tenant, chain, head, markers)
}
