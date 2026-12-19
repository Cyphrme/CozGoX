// Package keccak registers the Keccak-256 hash algorithm with Coz. Keccak-256
// is the original Keccak used by Ethereum, not NIST SHA3-256, which differs in
// padding. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/keccak"
package keccak

import (
	"hash"

	"github.com/cyphrme/coz"
	"golang.org/x/crypto/sha3"
)

// Keccak256 is the Keccak-256 hash `alg`.
const Keccak256 coz.HshAlg = "Keccak-256"

// Keccak and KeccakFam are the genus and family of Keccak-256.
const (
	Keccak    coz.GenAlg = "Keccak"
	KeccakFam coz.FamAlg = "Keccak"
)

// keccakAlg implements [coz.HshAlgImpl] and [coz.StreamHasher] for Keccak-256.
type keccakAlg struct{}

// Params implements [coz.HshAlgImpl].
func (keccakAlg) Params() coz.Params {
	return coz.Params{
		Name: string(Keccak256), Genus: Keccak, Family: KeccakFam, HashSize: 32,
	}
}

// NewStreamHash implements [coz.StreamHasher].
func (keccakAlg) NewStreamHash() hash.Hash { return sha3.NewLegacyKeccak256() }

// Hash implements [coz.HshAlgImpl].
func (keccakAlg) Hash(msg []byte) (coz.B64, error) {
	d := sha3.NewLegacyKeccak256()
	d.Write(msg)
	return d.Sum(nil), nil
}

// init registers Keccak-256 with Coz.
func init() {
	coz.RegisterHshAlg(keccakAlg{})
}
