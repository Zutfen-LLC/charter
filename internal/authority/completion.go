// SPDX-License-Identifier: Apache-2.0
package authority

import "encoding/json"

// CompletionReceiptDigest binds the immutable pre-root completion identity.
// ReceiptDigest and AuditID are derived later and excluded to avoid a cycle.
func CompletionReceiptDigest(tuple CompletionTuple) Digest {
	tuple.ReceiptDigest = ZeroDigest
	tuple.AuditID = ""
	encoded, err := json.Marshal(tuple)
	if err != nil {
		return ZeroDigest
	}
	return hash([]byte("pp10-recovery-receipt-v1"), encoded)
}
