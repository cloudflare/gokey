// Package mldsa implements deterministic ML-DSA key generation from a
// caller-provided random stream.
package mldsa

import (
	"crypto/mldsa"
	"io"

	"golang.org/x/crypto/ed25519"
)

// GenerateKey reads a FIPS 204 seed from rand and expands it into an ML-DSA
// private key for the given parameter set.
func GenerateKey(params mldsa.Parameters, rand io.Reader) (*mldsa.PrivateKey, error) {
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}

	return mldsa.NewPrivateKey(params, seed)
}

// MLDSA44Ed25519PrivateKey is a composite ML-DSA-44 and Ed25519 private key,
// as used by draft-ietf-sshm-composite-sigs.
type MLDSA44Ed25519PrivateKey struct {
	MLDSA   *mldsa.PrivateKey
	Ed25519 ed25519.PrivateKey
}

// GenerateMLDSA44Ed25519Key reads the ML-DSA-44 seed and then the Ed25519 seed
// from rand and expands them into a composite private key.
func GenerateMLDSA44Ed25519Key(rand io.Reader) (*MLDSA44Ed25519PrivateKey, error) {
	mldsaKey, err := GenerateKey(mldsa.MLDSA44(), rand)
	if err != nil {
		return nil, err
	}

	_, edKey, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, err
	}

	return &MLDSA44Ed25519PrivateKey{MLDSA: mldsaKey, Ed25519: edKey}, nil
}
