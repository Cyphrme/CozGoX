// Package slhdsa registers the SLH-DSA signing algorithms SLH-DSA-SHA2-128s
// and SLH-DSA-SHAKE-128s with Coz. Both are pure FIPS 205 SLH-DSA with an
// empty context. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/slhdsa"
package slhdsa

import (
	"crypto/rand"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cyphrme/coz"
)

// SLH-DSA signing algs.
const (
	SLHDSASHA2128s  coz.SigAlg = "SLH-DSA-SHA2-128s"
	SLHDSASHAKE128s coz.SigAlg = "SLH-DSA-SHAKE-128s"
)

// SLHDSA is the genus of the SLH-DSA algs, and Hash is their family.
const (
	SLHDSA coz.GenAlg = "SLHDSA"
	Hash   coz.FamAlg = "Hash"
)

const (
	pubSize = 32 // PK.seed || PK.root
	prvSize = 64 // SK.seed || SK.prf || PK.seed || PK.root
	sigSize = 7856
)

// slhdsaAlg implements [coz.SigAlgImpl] for an SLH-DSA `alg`.
type slhdsaAlg struct {
	name coz.SigAlg
	id   slhdsa.ID
	hash coz.HshAlg
}

// Params implements [coz.SigAlgImpl].
func (a slhdsaAlg) Params() coz.Params {
	return coz.Params{
		Name: string(a.name), Genus: SLHDSA, Family: Hash, Hash: a.hash,
		PubSize: pubSize, PrvSize: prvSize, SigSize: sigSize,
	}
}

// Generate implements [coz.SigAlgImpl]. `prv` is the 64 byte FIPS 205 private
// key, whose last 32 bytes are `pub`.
func (a slhdsaAlg) Generate() (prv, pub coz.B64, err error) {
	p, s, err := slhdsa.GenerateKey(rand.Reader, a.id)
	if err != nil {
		return nil, nil, err
	}
	prv, err = s.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	pub, err = p.MarshalBinary()
	return prv, pub, err
}

// privateKey parses `prv`, or returns false if `prv` is the wrong length.
func (a slhdsaAlg) privateKey(prv coz.B64) (slhdsa.PrivateKey, bool) {
	k := slhdsa.PrivateKey{ID: a.id}
	if len(prv) != prvSize || k.UnmarshalBinary(prv) != nil {
		return k, false
	}
	return k, true
}

// Pub implements [coz.SigAlgImpl], returning `pub` stored in `prv`, or nil if
// `prv` is invalid.
func (a slhdsaAlg) Pub(prv coz.B64) coz.B64 {
	k, ok := a.privateKey(prv)
	if !ok {
		return nil
	}
	pub, err := k.PublicKey().MarshalBinary()
	if err != nil {
		return nil
	}
	return pub
}

// Sign implements [coz.SigAlgImpl]. It signs `cad` as the message with an
// empty context. Signing is randomized, so signing the same `cad` twice
// gives different sigs.
func (a slhdsaAlg) Sign(prv, cad coz.B64) (coz.B64, error) {
	k, ok := a.privateKey(prv)
	if !ok {
		return nil, coz.ErrKey
	}
	return slhdsa.SignRandomized(&k, rand.Reader, slhdsa.NewMessage(cad), nil)
}

// Verify implements [coz.SigAlgImpl].
func (a slhdsaAlg) Verify(pub, cad, sig coz.B64) bool {
	k := slhdsa.PublicKey{ID: a.id}
	if len(pub) != pubSize || k.UnmarshalBinary(pub) != nil {
		return false
	}
	return slhdsa.Verify(&k, slhdsa.NewMessage(cad), sig, nil)
}

// init registers the SLH-DSA algs with Coz.
func init() {
	coz.RegisterSigAlg(slhdsaAlg{SLHDSASHA2128s, slhdsa.SHA2_128s, coz.SHA256})
	coz.RegisterSigAlg(slhdsaAlg{SLHDSASHAKE128s, slhdsa.SHAKE_128s, coz.SHAKE128})
}
