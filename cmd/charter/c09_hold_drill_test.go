//go:build retention_drill

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// c09HoldAfterExport implements the real-native H01 overlap/release slice for
// runC09Workflow to wire after its first held package has been generated.
//
// holdIDs is [first, remaining]; refs must be exact refs for the held turn.
// sweep and heldDisposalAttempt are production-HTTP adapters using the same
// authenticated do/parse closures as runC09Workflow. baseDisposalAttempt is
// a separate post-release production purge attempt (the held attempt may
// have advanced lifecycle state, so it must not be replayed). freshPackage
// must perform a new request/independent approval/generation/retrieval and
// return its package route; it must not return the original package route.
func c09HoldAfterExport(
	t *testing.T,
	ctx context.Context,
	root string,
	native *s3transport.Client,
	do func(method, path, actor, key string, payload any, want int) c09HTTPResult,
	parse func(c09HTTPResult) map[string]any,
	holdIDs [2]string,
	refs []evidence.VersionRef,
	sweep func(),
	heldDisposalAttempt func() c09HTTPResult,
	baseDisposalAttempt func() c09HTTPResult,
	priorPackage string,
	freshPackage func() string,
) {
	t.Helper()
	if native == nil || do == nil || parse == nil || sweep == nil || heldDisposalAttempt == nil || baseDisposalAttempt == nil || freshPackage == nil {
		t.Fatal("c09 hold drill requires native client and production-path adapters")
	}
	if holdIDs[0] == "" || holdIDs[1] == "" || holdIDs[0] == holdIDs[1] || len(refs) == 0 {
		t.Fatal("c09 hold drill requires two distinct effective holds and exact-version refs")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	states := func(want string) {
		t.Helper()
		for _, ref := range refs {
			state, err := native.LegalHold(ctx, ref.Key, ref.Version)
			must(err)
			if state != want {
				t.Fatalf("native exact-version hold %s/%s = %q; want %q", ref.Key, ref.Version, state, want)
			}
			version, err := native.Read(ctx, ref.Key, ref.Version)
			must(err)
			if version.ID != ref.Version || version.Mode != "COMPLIANCE" || !version.Until.After(time.Now()) {
				t.Fatalf("exact version lost base COMPLIANCE protection: %+v", ref)
			}
		}
	}
	firstRelease := parse(do("POST", "/v1/holds/"+holdIDs[0]+"/release", "records", "", map[string]any{"reason": "C09 H01 release first overlapping hold"}, 200))
	if firstRelease["state"] != "released" {
		t.Fatalf("first hold release was not acknowledged: %v", firstRelease)
	}
	states("ON")

	// The supported sweep is a production route and must leave the item
	// protected while the second effective hold remains.
	sweep()
	blocked := heldDisposalAttempt()
	if blocked.Status != 200 || parse(blocked)["outcome"] != "not_eligible" {
		t.Fatalf("scoped disposal attempt succeeded while second hold is effective: HTTP %d", blocked.Status)
	}
	states("ON")

	for _, ref := range refs {
		if err := native.DeleteVersion(ctx, ref.Key, ref.Version); !errors.Is(err, s3transport.ErrObjectProtected) {
			t.Fatalf("native delete must be refused while overlap is effective: %v", err)
		}
	}
	if priorPackage != "" {
		stale := do("GET", priorPackage, "reviewer", "", nil, 409)
		if stale.Status != 409 {
			t.Fatalf("stale prior package was not refused: %d", stale.Status)
		}
	}
	fresh := freshPackage()
	if fresh == "" || fresh == priorPackage {
		t.Fatal("fresh held export must use a distinct package route")
	}
	freshRead := do("GET", fresh, "reviewer", "", nil, 200)
	if freshRead.Bytes == 0 {
		t.Fatal("fresh held export returned an empty package")
	}

	secondRelease := parse(do("POST", "/v1/holds/"+holdIDs[1]+"/release", "records", "", map[string]any{"reason": "C09 H01 final overlapping hold release"}, 200))
	if secondRelease["state"] != "released" {
		t.Fatalf("final hold release was not acknowledged: %v", secondRelease)
	}
	states("OFF")
	for _, ref := range refs {
		if err := native.DeleteVersion(ctx, ref.Key, ref.Version); err == nil || !errors.Is(err, s3transport.ErrObjectProtected) {
			t.Fatalf("native delete after hold release must still be refused by base COMPLIANCE retention: %s/%s: %v", ref.Key, ref.Version, err)
		}
	}
	postRelease := baseDisposalAttempt()
	if postRelease.Status != 200 || parse(postRelease)["outcome"] != "not_eligible" {
		t.Fatalf("physical disposal unexpectedly succeeded before base COMPLIANCE expiry: HTTP %d", postRelease.Status)
	}
	receipt := map[string]any{
		"scenario":      "H01-H02 bounded hold-release controls",
		"first_release": firstRelease,
		"sweep_and_disposal_refused_while_overlap_effective": true,
		"stale_prior_package_refused":                        priorPackage != "",
		"fresh_held_export_bytes":                            freshRead.Bytes,
		"fresh_held_export_sha256":                           freshRead.Digest,
		"final_release":                                      secondRelease,
		"native_hold_off_after_final_release":                true,
		"native_delete_refused_by_base_compliance":           true,
		"base_retention_expiry_wait":                         "not performed; bucket default is one day",
	}
	b, err := json.MarshalIndent(receipt, "", "  ")
	must(err)
	if err := os.WriteFile(filepath.Join(root, "c09-hold-release.json"), append(b, '\n'), 0600); err != nil {
		t.Fatal(fmt.Errorf("write hold receipt: %w", err))
	}
}
