// SPDX-License-Identifier: Apache-2.0
package records_test

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/testdb"
)

// This records the current guarded-writer boundary for the unresolved Q-30
// re-enable design: the recovery role can advance the epoch but cannot change
// disabled_at, and the serving role must not receive that missing privilege.
func TestGuardedEpochACLHasNoUserReenableWriteAuthority(t *testing.T) {
	owner := testdb.New(t)
	var recoveryEpoch, recoveryDisabledAt, servingDisabledAt bool
	err := owner.QueryRow(context.Background(), `SELECT
		has_column_privilege('charter_synthetic_recovery','users','protected_membership_epoch','UPDATE'),
		has_column_privilege('charter_synthetic_recovery','users','disabled_at','UPDATE'),
		has_column_privilege('charter_synthetic_inspection','users','disabled_at','UPDATE')`).Scan(&recoveryEpoch, &recoveryDisabledAt, &servingDisabledAt)
	if err != nil {
		t.Fatal(err)
	}
	if !recoveryEpoch || recoveryDisabledAt || servingDisabledAt {
		t.Fatalf("unexpected user epoch ACL: recovery_epoch=%t recovery_disabled_at=%t serving_disabled_at=%t", recoveryEpoch, recoveryDisabledAt, servingDisabledAt)
	}
}
