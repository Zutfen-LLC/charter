// SPDX-License-Identifier: Apache-2.0

package records

import "testing"

func TestInspectionBeforeProjectionDefensive(t *testing.T) {
	good := `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123456,"approval_revision":9}`
	cases := []struct {
		name, proof, live string
		want              bool
	}{
		{"exact", good, good, true},
		{"equivalent numeric precision", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.1234560,"approval_revision":9}`, true},
		{"missing proof", "", good, false},
		{"malformed proof", `{`, good, false},
		{"missing field", `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123456}`, good, false},
		{"null vs omitted", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","expires_at":1700000000.123456,"approval_revision":9}`, false},
		{"timestamp mismatch", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123457,"approval_revision":9}`, false},
		{"revision mismatch", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123456,"approval_revision":10}`, false},
		{"duplicate", `{"grant_id":null,"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123456,"approval_revision":9}`, good, false},
		{"malformed live", good, `null`, false},
		{"grant mismatch", good, `{"grant_id":"33333333-3333-3333-3333-333333333333","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":null,"expires_at":1700000000.123456,"approval_revision":9}`, false},
		{"approver mismatch", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"33333333-3333-3333-3333-333333333333","revoked_at":null,"expires_at":1700000000.123456,"approval_revision":9}`, false},
		{"revoked live", good, `{"grant_id":"11111111-1111-1111-1111-111111111111","approver_id":"22222222-2222-2222-2222-222222222222","revoked_at":1700000000,"expires_at":1700000000.123456,"approval_revision":9}`, false},
		{"unapproved exact", `{"grant_id":null,"approver_id":null,"revoked_at":null,"expires_at":null,"approval_revision":null}`, `{"grant_id":null,"approver_id":null,"revoked_at":null,"expires_at":null,"approval_revision":null}`, true},
		{"partial approval invalid", `{"grant_id":null,"approver_id":null,"revoked_at":null,"expires_at":null,"approval_revision":9}`, `{"grant_id":null,"approver_id":null,"revoked_at":null,"expires_at":null,"approval_revision":9}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inspectionBeforeEqual([]byte(tc.proof), []byte(tc.live)); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
