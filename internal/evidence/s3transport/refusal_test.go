package s3transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// SeaweedFS refuses object-lock protected deletes with 403 AccessDenied. The
// sentinel must survive for callers while the raw status and service code stay
// available for receipts, so a drill can show the code it actually received.
func TestDeleteVersionRefusalKeepsSentinelAndRawServiceCode(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<Error><Code>AccessDenied</Code><Message>Access Denied.</Message><RequestId>1</RequestId></Error>`)
	})
	err := c.DeleteVersion(context.Background(), "k", "v1")
	if !errors.Is(err, ErrObjectProtected) {
		t.Fatalf("protected sentinel lost: %v", err)
	}
	status, code, ok := RefusalDetail(err)
	if !ok || status != http.StatusForbidden || code != "AccessDenied" {
		t.Fatalf("refusal detail = (%d, %q, %v), want (403, AccessDenied, true)", status, code, ok)
	}
	if _, _, ok := RefusalDetail(ErrObjectProtected); ok {
		t.Fatal("bare sentinel must not claim refusal detail")
	}
}
