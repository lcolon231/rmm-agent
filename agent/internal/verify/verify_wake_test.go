// SPDX-License-Identifier: AGPL-3.0-only
package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/lcolon231/rmm/agent/internal/protocol"
)

// TestVerifyAcceptsWakeOnLAN guards the kind allowlist for issue #369, the same
// gap issue #58 hit: a kind missing here is refused before its signature is
// even checked.
func TestVerifyAcceptsWakeOnLAN(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		issued = "2026-07-18T12:00:00Z"
		expiry = "2026-07-18T12:05:00Z"
		nonce  = "AAAAAAAAAAAAAAAAAAAAAA"
	)
	payload := json.RawMessage(`{"mac_addresses":["00:11:22:33:44:55"]}`)
	msg, err := canonicalCommandBytes(
		protocol.CommandEnvelopeV2, protocol.CommandSchemaV1,
		"c1", "a1", "wake_on_lan", payload, issued, expiry, nonce,
	)
	if err != nil {
		t.Fatalf("wake_on_lan must be an accepted command kind: %v", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	if err := Verify(
		pub, protocol.CommandEnvelopeV2, protocol.CommandSchemaV1,
		"c1", "a1", "wake_on_lan", payload, issued, expiry, nonce, sig,
	); err != nil {
		t.Fatalf("Verify rejected a valid wake_on_lan command: %v", err)
	}
}
