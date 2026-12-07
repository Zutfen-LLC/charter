// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	"testing"
)

func appendPendingFixture(t *testing.T, c *Client, p1 *AppendRequest) {
	t.Helper()
	b := p1.Admission
	p0 := FencePendingPayload{ControlClass: b.Kind, OpID: b.ID, Generation: b.Generation, Request: *p1}
	if _, _, err := c.Append(context.Background(), &AppendRequest{Kind: KindFencePending, TenantID: p1.TenantID, ExpectedSlot: p1.ExpectedSlot - 1, ExpectedAuthorityHead: p1.ExpectedAuthorityHead, Payload: mustJSON(t, p0)}); err != nil {
		t.Fatal(err)
	}
}
