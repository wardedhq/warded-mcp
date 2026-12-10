// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"crypto/ed25519"
	"fmt"

	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded/protocol/identity"
)

// gatewayPurpose derives the gateway's Ed25519 seed from the master key.
const gatewayPurpose = "gateway-ed25519"

// GatewayDID returns G, this gateway's identity: the did:key of the
// Ed25519 key derived from the master key. Requests name it as their
// server; it signs nothing in this version. It is computed by serve and
// by the CLI, and copied into each agent item so that the relay never
// needs the master key.
func GatewayDID(master []byte) (string, error) {
	seed, err := keystore.SubKey(master, gatewayPurpose)
	if err != nil {
		return "", fmt.Errorf("authstore: gateway key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("authstore: gateway key: %d-byte seed", len(seed))
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return identity.EncodeDIDKey(pub), nil
}
