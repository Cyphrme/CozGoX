// Package sr25519 registers the Sr25519 signing algorithm with Coz. Sr25519
// is Schnorrkel on Ristretto255, as used by Substrate. `prv` is the 32 byte
// mini secret, expanded with ExpandEd25519, which is the expansion Substrate
// uses, so `pub` is derivable from `prv`. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/sr25519"
//
// Signing and verification use the signing context "coz"
// ([schnorrkel.NewSigningContext]). Schnorrkel signatures made with another
// context, such as "substrate" used by Substrate, do not verify as Sr25519.
package sr25519

import (
	schnorrkel "github.com/ChainSafe/go-schnorrkel"
	"github.com/cyphrme/coz"
)

// Sr25519 is the Schnorrkel signing `alg`.
const Sr25519 coz.SigAlg = "Sr25519"

// Schnorrkel is the genus of Sr25519, in the EC family.
const Schnorrkel coz.GenAlg = "Schnorrkel"

// context is the Schnorrkel signing context for Sr25519.
const context = "coz"

const (
	keySize = schnorrkel.MiniSecretKeySize // 32
	sigSize = schnorrkel.SignatureSize     // 64
)

// sr25519Alg implements [coz.SigAlgImpl] and [coz.PubChecker] for Sr25519.
type sr25519Alg struct{}

// Params implements [coz.SigAlgImpl].
func (sr25519Alg) Params() coz.Params {
	return coz.Params{
		Name: string(Sr25519), Genus: Schnorrkel, Family: coz.EC, Hash: coz.SHA512,
		PubSize: keySize, PrvSize: keySize, SigSize: sigSize,
	}
}

// secretKey expands the mini secret `prv` with ExpandEd25519, or returns nil
// if `prv` is the wrong length.
func secretKey(prv coz.B64) *schnorrkel.SecretKey {
	if len(prv) != keySize {
		return nil
	}
	mini, err := schnorrkel.NewMiniSecretKeyFromRaw([keySize]byte(prv))
	if err != nil {
		return nil
	}
	return mini.ExpandEd25519()
}

// Generate implements [coz.SigAlgImpl], returning a random mini secret `prv`
// and its `pub`.
func (sr25519Alg) Generate() (prv, pub coz.B64, err error) {
	mini, err := schnorrkel.GenerateMiniSecretKey()
	if err != nil {
		return nil, nil, err
	}
	m := mini.Encode()
	p := mini.Public().Encode()
	return m[:], p[:], nil
}

// Pub implements [coz.SigAlgImpl], returning `pub` for the mini secret `prv`,
// or nil if `prv` is invalid.
func (sr25519Alg) Pub(prv coz.B64) coz.B64 {
	sk := secretKey(prv)
	if sk == nil {
		return nil
	}
	pk, err := sk.Public()
	if err != nil {
		return nil
	}
	p := pk.Encode()
	return p[:]
}

// CheckPub implements [coz.PubChecker], erroring if `pub` does not decode to
// a Ristretto255 point.
func (sr25519Alg) CheckPub(pub coz.B64) error {
	if len(pub) != keySize {
		return coz.ErrKey
	}
	_, err := schnorrkel.NewPublicKey([keySize]byte(pub))
	return err
}

// Sign implements [coz.SigAlgImpl]. It signs `cad` in the signing context
// "coz". Schnorrkel signing is randomized, so signing the same `cad` twice
// gives different sigs.
func (sr25519Alg) Sign(prv, cad coz.B64) (coz.B64, error) {
	sk := secretKey(prv)
	if sk == nil {
		return nil, coz.ErrKey
	}
	sig, err := sk.Sign(schnorrkel.NewSigningContext([]byte(context), cad))
	if err != nil {
		return nil, err
	}
	s := sig.Encode()
	return s[:], nil
}

// Verify implements [coz.SigAlgImpl]. It verifies `sig` over `cad` in the
// signing context "coz", and requires the Schnorrkel signature marker bit, so
// each `sig` has one valid form.
func (sr25519Alg) Verify(pub, cad, sig coz.B64) bool {
	if len(pub) != keySize || len(sig) != sigSize {
		return false
	}
	pk, err := schnorrkel.NewPublicKey([keySize]byte(pub))
	if err != nil {
		return false
	}
	var s schnorrkel.Signature
	if err := s.Decode([sigSize]byte(sig)); err != nil {
		return false
	}
	ok, err := pk.Verify(&s, schnorrkel.NewSigningContext([]byte(context), cad))
	return err == nil && ok
}

// init registers Sr25519 with Coz.
func init() {
	coz.RegisterSigAlg(sr25519Alg{})
}
