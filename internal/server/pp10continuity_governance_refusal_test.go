//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

// pp10GovernanceRefusalPair checks the exact operation-local chain suffix,
// not aggregate counts across refused and successfully approved operations.
// The caller reads this suffix immediately after its actual HTTP refusal.
func pp10GovernanceRefusalPair(chain []authority.Record, after uint64, tenant, kind, actor, grant string) (string, error) {
	id, _, err := pp10GovernanceRefusalPairCore(chain, after, tenant, kind, actor, &grant)
	return id, err
}

// A fresh approval has no independently committed target to compare against.
// Check its canonical reserved identity and prior-set freshness separately.
func pp10FreshApprovalRefusalPair(chain []authority.Record, after uint64, tenant, actor string, prior map[string]bool) (string, string, error) {
	id, target, err := pp10GovernanceRefusalPairCore(chain, after, tenant, "approve", actor, nil)
	if err != nil {
		return "", "", err
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(target) || target == "00000000-0000-0000-0000-000000000000" || prior[target] {
		return "", "", fmt.Errorf("approval reserved target is invalid or not fresh")
	}
	return id, target, nil
}

func pp10GovernanceRefusalPairCore(chain []authority.Record, after uint64, tenant, kind, actor string, grant *string) (string, string, error) {
	if len(chain) != 2 || chain[0].Kind != authority.KindIntent || chain[1].Kind != authority.KindCancel || chain[0].Slot != after+1 || chain[1].Slot != after+2 {
		return "", "", fmt.Errorf("refusal must have exactly one ordered intent/cancel pair")
	}
	if chain[0].TenantID != tenant || chain[1].TenantID != tenant || chain[0].Position != 0 || chain[1].Position != 0 {
		return "", "", fmt.Errorf("refusal pair tenant or non-positioned identity mismatch")
	}
	var intent authority.IntentPayload
	var cancel authority.CancelPayload
	if json.Unmarshal(chain[0].Payload, &intent) != nil || json.Unmarshal(chain[1].Payload, &cancel) != nil {
		return "", "", fmt.Errorf("malformed refusal pair payload")
	}
	if intent.IntentID == "" || intent.Transition.IntentID != intent.IntentID || cancel.IntentID != intent.IntentID {
		return "", "", fmt.Errorf("refusal cancel does not bind exact intent ID")
	}
	transition := intent.Transition
	if transition.Kind != kind || transition.GrantTable != "synthetic_membership_grants" || (grant != nil && transition.GrantID != *grant) || transition.ActorID != actor || transition.RequestedBy != actor || cancel.ActorID != actor || cancel.Reason != "governance_refused" {
		return "", "", fmt.Errorf("refusal pair operation, target, actor or reason mismatch")
	}
	return intent.IntentID, transition.GrantID, nil
}

// These are validator fixtures only, not fabricated AC execution evidence.
func TestPP10FreshApprovalRefusalTarget(t *testing.T) {
	good := "a1234567-1234-4234-8234-123456789abc"
	intent := authority.IntentPayload{IntentID: "intent", Transition: authority.TransitionPayload{IntentID: "intent", Kind: "approve", GrantTable: "synthetic_membership_grants", GrantID: good, ActorID: "actor", RequestedBy: "actor"}}
	cancel := authority.CancelPayload{IntentID: "intent", Reason: "governance_refused", ActorID: "actor"}
	marshal := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pair := []authority.Record{{Slot: 12, Kind: authority.KindIntent, TenantID: "tenant", Payload: marshal(intent)}, {Slot: 13, Kind: authority.KindCancel, TenantID: "tenant", Payload: marshal(cancel)}}
	if _, target, err := pp10FreshApprovalRefusalPair(pair, 11, "tenant", "actor", map[string]bool{}); err != nil || target != good {
		t.Fatalf("valid target: %q %v", target, err)
	}
	for _, target := range []string{"", "bad", "00000000-0000-0000-0000-000000000000", "A1234567-1234-4234-8234-123456789ABC", good} {
		t.Run("target="+target, func(t *testing.T) {
			changed := append([]authority.Record(nil), pair...)
			wrong := intent
			wrong.Transition.GrantID = target
			changed[0].Payload = marshal(wrong)
			if _, _, err := pp10FreshApprovalRefusalPair(changed, 11, "tenant", "actor", map[string]bool{good: true}); err == nil {
				t.Fatal("invalid or preexisting target accepted")
			}
		})
	}
}

// Real producer payloads are separately checked by native Q-19.
func TestPP10GovernanceRefusalPairRejectsMisboundCancel(t *testing.T) {
	marshal := func(value any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	intent := authority.IntentPayload{IntentID: "refused-revoke", Transition: authority.TransitionPayload{IntentID: "refused-revoke", Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: "grant", ActorID: "actor", RequestedBy: "actor"}}
	cancel := authority.CancelPayload{IntentID: intent.IntentID, Reason: "governance_refused", ActorID: "actor"}
	pair := []authority.Record{{Slot: 12, Kind: authority.KindIntent, TenantID: "tenant", Payload: marshal(intent)}, {Slot: 13, Kind: authority.KindCancel, TenantID: "tenant", Payload: marshal(cancel)}}
	if id, err := pp10GovernanceRefusalPair(pair, 11, "tenant", "revoke", "actor", "grant"); err != nil || id != intent.IntentID {
		t.Fatalf("valid refusal pair: id=%q err=%v", id, err)
	}
	for _, other := range []string{"", "unrelated-intent", "refused-approve"} {
		t.Run("cancel-intent="+other, func(t *testing.T) {
			changed := append([]authority.Record(nil), pair...)
			wrong := cancel
			wrong.IntentID = other
			changed[1].Payload = marshal(wrong)
			if _, err := pp10GovernanceRefusalPair(changed, 11, "tenant", "revoke", "actor", "grant"); err == nil {
				t.Fatal("misbound governance_refused cancel was accepted despite unchanged pair cardinality")
			}
		})
	}
	for _, field := range []string{"kind", "actor", "target", "nested-intent", "cancel-actor", "reason", "tenant", "slot", "extra-record"} {
		t.Run(field, func(t *testing.T) {
			changed := append([]authority.Record(nil), pair...)
			i, c := intent, cancel
			switch field {
			case "kind":
				i.Transition.Kind = "approve"
			case "actor":
				i.Transition.ActorID = "other"
			case "target":
				i.Transition.GrantID = "other"
			case "nested-intent":
				i.Transition.IntentID = "other"
			case "cancel-actor":
				c.ActorID = "other"
			case "reason":
				c.Reason = "already_effect"
			case "tenant":
				changed[1].TenantID = "other"
			case "slot":
				changed[1].Slot++
			case "extra-record":
				changed = append(changed, pair[1])
			}
			changed[0].Payload, changed[1].Payload = marshal(i), marshal(c)
			if _, err := pp10GovernanceRefusalPair(changed, 11, "tenant", "revoke", "actor", "grant"); err == nil {
				t.Fatalf("%s mismatch accepted", field)
			}
		})
	}
}
