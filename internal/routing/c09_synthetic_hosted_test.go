package routing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
)

func TestC09SyntheticHostedCompositionIsOptInAndPolicyBound(t *testing.T) {
	base := DefaultConfig()
	base.Policy = Policy{AllowedModelIDs: []string{"hosted-test"}}
	if _, err := base.Resolve("hosted-test"); err == nil || err.Error() != "routing: model disabled" {
		t.Fatalf("default hosted route changed: %v", err)
	}

	pilot := EnableC09SyntheticHosted(DefaultConfig())
	pilot.Policy = Policy{AllowedModelIDs: []string{"hosted-test"}}
	m, err := pilot.Resolve("hosted-test")
	if err != nil {
		t.Fatalf("explicit synthetic route refused: %v", err)
	}
	if m.ID != "hosted-test" || m.Class != ClassHosted || m.Kind != KindDeterministicB || m.Destination != (evidence.Destination{Provider: "charter-synthetic", EndpointID: "in-process-c09-hosted", ModelID: "deterministic-b-hosted"}) {
		t.Fatalf("unexpected hosted synthetic identity: %#v", m)
	}
	if amount, ok := cost(m, 78, 94); !ok || amount != 172 {
		t.Fatalf("hosted deterministic route did not price observed usage: %d, %t", amount, ok)
	}
	localOnly := pilot
	localOnly.Policy = Policy{AllowedModelIDs: []string{"hosted-test"}, LocalOnly: true}
	if _, err := localOnly.Resolve("hosted-test"); err == nil || err.Error() != "routing: non-local model denied" {
		t.Fatalf("local-only guard was not operative for allowlisted hosted route: %v", err)
	}
	if _, err := pilot.Resolve("det-b"); err == nil {
		t.Fatal("pilot composition widened model allowlist")
	}
}

func TestC09HostedRouteUsesOnlyDeterministicBWithoutEndpoint(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	cfg := EnableC09SyntheticHosted(DefaultConfig())
	cfg.Endpoint = srv.URL
	cfg.Policy = Policy{AllowedModelIDs: []string{"hosted-test"}}
	m, err := cfg.Resolve("hosted-test")
	if err != nil {
		t.Fatal(err)
	}
	out, err := (DeterministicAdapter{Kind: m.Kind}).Invoke(context.Background(), m, []byte("synthetic input"))
	if err != nil || !out.ModelOutcome.Complete || !out.DeterministicUsage || calls != 0 {
		t.Fatalf("out=%+v err=%v endpoint_calls=%d", out, err, calls)
	}
	ordinary := DefaultConfig()
	ordinary.Policy = Policy{AllowedModelIDs: []string{"hosted-test"}}
	if _, err := ordinary.Resolve("hosted-test"); err == nil {
		t.Fatal("ordinary configuration enabled hosted-test")
	}
}
