// Package blake2 registers the BLAKE2 hash algorithms BLAKE2b-256,
// BLAKE2b-512, and BLAKE2s-256 with Coz. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/blake2"
package blake2

import (
	"hash"

	"github.com/cyphrme/coz"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
)

// BLAKE2 hash algs.
const (
	BLAKE2b256 coz.HshAlg = "BLAKE2b-256"
	BLAKE2b512 coz.HshAlg = "BLAKE2b-512"
	BLAKE2s256 coz.HshAlg = "BLAKE2s-256"
)

// BLAKE2 is the genus of the BLAKE2 hash algs, in the BLAKE family.
const BLAKE2 coz.GenAlg = "BLAKE2"

// blake2Alg implements [coz.HshAlgImpl] and [coz.StreamHasher] for a BLAKE2
// hash `alg`.
type blake2Alg struct {
	params  coz.Params
	newHash func() hash.Hash
}

// Params implements [coz.HshAlgImpl].
func (b blake2Alg) Params() coz.Params { return b.params }

// NewStreamHash implements [coz.StreamHasher].
func (b blake2Alg) NewStreamHash() hash.Hash { return b.newHash() }

// Hash implements [coz.HshAlgImpl].
func (b blake2Alg) Hash(msg []byte) (coz.B64, error) {
	d := b.newHash()
	d.Write(msg)
	return d.Sum(nil), nil
}

// newBLAKE2b256 returns an unkeyed BLAKE2b hash with a 256 bit digest.
func newBLAKE2b256() hash.Hash {
	h, _ := blake2b.New256(nil) // A nil key is always valid.
	return h
}

// newBLAKE2b512 returns an unkeyed BLAKE2b hash with a 512 bit digest.
func newBLAKE2b512() hash.Hash {
	h, _ := blake2b.New512(nil) // A nil key is always valid.
	return h
}

// newBLAKE2s256 returns an unkeyed BLAKE2s hash with a 256 bit digest.
func newBLAKE2s256() hash.Hash {
	h, _ := blake2s.New256(nil) // A nil key is always valid.
	return h
}

// init registers the BLAKE2 hash algs with Coz.
func init() {
	coz.RegisterHshAlg(blake2Alg{
		params:  coz.Params{Name: string(BLAKE2b256), Genus: BLAKE2, Family: coz.BLAKE, HashSize: 32},
		newHash: newBLAKE2b256,
	})
	coz.RegisterHshAlg(blake2Alg{
		params:  coz.Params{Name: string(BLAKE2b512), Genus: BLAKE2, Family: coz.BLAKE, HashSize: 64},
		newHash: newBLAKE2b512,
	})
	coz.RegisterHshAlg(blake2Alg{
		params:  coz.Params{Name: string(BLAKE2s256), Genus: BLAKE2, Family: coz.BLAKE, HashSize: 32},
		newHash: newBLAKE2s256,
	})
}
