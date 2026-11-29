// SPDX-License-Identifier: AGPL-3.0-only
package verify

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/lcolon231/rmm/agent/internal/protocol"
)

// TestVerifierAcceptsExactlyTheContractKinds keeps the signature allowlist in
// canonicalCommandBytes in step with the contract schemas. Issue #58 shipped a
// kind the server signed but this allowlist refused before checking the
// signature. The server side of this check is
// server/tests/test_command_kind_parity.py; see
// docs/agents/adding-a-command-kind.md.
func TestVerifierAcceptsExactlyTheContractKinds(t *testing.T) {
	const (
		issued = "2026-07-18T12:00:00Z"
		expiry = "2026-07-18T12:05:00Z"
		nonce  = "AAAAAAAAAAAAAAAAAAAAAA"
	)
	for _, contract := range []string{"command-v2", "command-v3"} {
		kinds := contractKinds(t, contract)
		if len(kinds) == 0 {
			t.Fatalf("%s lists no kinds", contract)
		}
		for _, kind := range kinds {
			_, err := canonicalCommandBytes(
				protocol.CommandEnvelopeV2, protocol.CommandSchemaV1,
				"c1", "a1", kind, json.RawMessage(`{}`), issued, expiry, nonce,
			)
			if err != nil && strings.Contains(err.Error(), "unsupported command kind") {
				t.Errorf("%s lists %q but the verifier refuses it: add it to canonicalCommandBytes", contract, kind)
			}
		}
	}

	_, err := canonicalCommandBytes(
		protocol.CommandEnvelopeV2, protocol.CommandSchemaV1,
		"c1", "a1", "not_a_contract_kind", json.RawMessage(`{}`), issued, expiry, nonce,
	)
	if err == nil || !strings.Contains(err.Error(), "unsupported command kind") {
		t.Fatalf("a kind outside the contract must be refused, got %v", err)
	}
}

func contractKinds(t *testing.T, contract string) []string {
	t.Helper()
	data, err := os.ReadFile("../../../contracts/" + contract + ".schema.json")
	if err != nil {
		t.Fatalf("read %s: %v", contract, err)
	}
	var schema struct {
		Properties struct {
			Kind struct {
				Enum []string `json:"enum"`
			} `json:"kind"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("parse %s: %v", contract, err)
	}
	return schema.Properties.Kind.Enum
}
