// SPDX-License-Identifier: Apache-2.0
package handoff

import (
	"encoding/json"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func TestPositiveDrainD15AcceptsVerifiedAdmissionBarrierReceipt(t *testing.T) {
	old := authority.Digest{1, 2, 3}
	var evidence DrainEvidence
	if err := json.Unmarshal([]byte(`{"engine_terminated":false,"admission_barrier_verified":true,"evidence":{"barrier_id":"b-17","login":"old-serving","session_census":0,"reconnect_sqlstate":"28000"},"system_identifier":"pg-system-7","no_prepared_xacts":true,"old_lineage_digest":"0102030000000000000000000000000000000000000000000000000000000000"}`), &evidence); err != nil {
		t.Fatal(err)
	}
	if !positiveDrain(evidence, old) {
		t.Fatal("positive verified admission barrier receipt was refused")
	}
}

func TestPositiveDrainD15RejectsMissingOrMalformedBarrierReceipt(t *testing.T) {
	old := authority.Digest{1, 2, 3}
	base := `{"engine_terminated":false,"admission_barrier_verified":true,"system_identifier":"pg-system-7","no_prepared_xacts":true,"old_lineage_digest":"0102030000000000000000000000000000000000000000000000000000000000"}`
	for name, raw := range map[string]string{
		"missing":      base,
		"null":         `{"engine_terminated":false,"admission_barrier_verified":true,"evidence":null,"system_identifier":"pg-system-7","no_prepared_xacts":true,"old_lineage_digest":"0102030000000000000000000000000000000000000000000000000000000000"}`,
		"empty-object": `{"engine_terminated":false,"admission_barrier_verified":true,"evidence":{},"system_identifier":"pg-system-7","no_prepared_xacts":true,"old_lineage_digest":"0102030000000000000000000000000000000000000000000000000000000000"}`,
		"invalid-json": `{"engine_terminated":false,"admission_barrier_verified":true,"evidence":not-json,"system_identifier":"pg-system-7","no_prepared_xacts":true,"old_lineage_digest":"0102030000000000000000000000000000000000000000000000000000000000"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var evidence DrainEvidence
			_ = json.Unmarshal([]byte(raw), &evidence)
			if positiveDrain(evidence, old) {
				t.Fatal("barrier accepted without a nonempty valid receipt")
			}
		})
	}
}
