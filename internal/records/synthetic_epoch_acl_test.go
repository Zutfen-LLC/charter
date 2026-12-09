// SPDX-License-Identifier: Apache-2.0
package records_test

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/testdb"
)

// Recovery owns only the guarded epoch delta; serving remains unable to write
// disabled_at, and audit INSERT does not imply audit read or mutation.
func TestGuardedEpochACLHasScopedRecoveryWriter(t *testing.T) {
	owner := testdb.New(t)
	var recoveryEpoch, recoveryDisabledAt, servingDisabledAt bool
	var recoveryAuditInsert, recoveryAuditRead, recoveryAuditUpdate, recoveryAuditDelete bool
	err := owner.QueryRow(context.Background(), `SELECT
		has_column_privilege('charter_synthetic_recovery','users','protected_membership_epoch','UPDATE'),
		has_column_privilege('charter_synthetic_recovery','users','disabled_at','UPDATE'),
		has_column_privilege('charter_synthetic_inspection','users','disabled_at','UPDATE'),
		has_table_privilege('charter_synthetic_recovery','audit_log','INSERT'),
		has_table_privilege('charter_synthetic_recovery','audit_log','SELECT'),
		has_table_privilege('charter_synthetic_recovery','audit_log','UPDATE'),
		has_table_privilege('charter_synthetic_recovery','audit_log','DELETE')`).Scan(&recoveryEpoch, &recoveryDisabledAt, &servingDisabledAt, &recoveryAuditInsert, &recoveryAuditRead, &recoveryAuditUpdate, &recoveryAuditDelete)
	if err != nil {
		t.Fatal(err)
	}
	if !recoveryEpoch || !recoveryDisabledAt || servingDisabledAt || !recoveryAuditInsert || recoveryAuditRead || recoveryAuditUpdate || recoveryAuditDelete {
		t.Fatalf("unexpected guarded epoch ACL: recovery_epoch=%t recovery_disabled_at=%t serving_disabled_at=%t audit_insert=%t audit_read=%t audit_update=%t audit_delete=%t", recoveryEpoch, recoveryDisabledAt, servingDisabledAt, recoveryAuditInsert, recoveryAuditRead, recoveryAuditUpdate, recoveryAuditDelete)
	}
}
