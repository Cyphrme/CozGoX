// Package bip340 registers the BIP340 signing algorithm with Coz. BIP340 is
// the Schnorr signature scheme for secp256k1 in BIP-340, with a 32 byte
// x-only `pub`, a 32 byte `prv`, a 64 byte `sig`, and `cad` as the message.
// Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/bip340"
package bip340

import (
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/cyphrme/coz"
)

// BIP340 is the BIP-340 Schnorr signing `alg`.
const BIP340 coz.SigAlg = "BIP340"

// Schnorr is the genus of BIP340, in the EC family.
const Schnorr coz.GenAlg = "Schnorr"

const (
	keySize = 32
	sigSize = schnorr.SignatureSize // 64
)

// bip340Alg implements [coz.SigAlgImpl] and [coz.PubChecker] for BIP340.
type bip340Alg struct{}

// Params implements [coz.SigAlgImpl].
func (bip340Alg) Params() coz.Params {
	return coz.Params{
		Name: string(BIP340), Genus: Schnorr, Family: coz.EC, Hash: coz.SHA256,
		PubSize: keySize, PrvSize: keySize, SigSize: sigSize,
	}
}

// parsePrv parses `prv` as a scalar d, which must be in [1, N-1].
func parsePrv(prv coz.B64) (*btcec.PrivateKey, error) {
	if len(prv) != keySize {
		return nil, coz.ErrKey
	}
	var d btcec.ModNScalar
	if overflow := d.SetByteSlice(prv); overflow || d.IsZero() {
		return nil, coz.ErrKey
	}
	return btcec.PrivKeyFromScalar(&d), nil
}

// Generate implements [coz.SigAlgImpl], returning a `prv` in [1, N-1] and its
// x-only `pub`.
func (bip340Alg) Generate() (prv, pub coz.B64, err error) {
	k, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, nil, err
	}
	return k.Serialize(), schnorr.SerializePubKey(k.PubKey()), nil
}

// Pub implements [coz.SigAlgImpl], returning the x-only `pub` for `prv`, or
// nil if `prv` is invalid. The x-only `pub` is the same whether the full
// public key has even or odd Y.
func (bip340Alg) Pub(prv coz.B64) coz.B64 {
	k, err := parsePrv(prv)
	if err != nil {
		return nil
	}
	return schnorr.SerializePubKey(k.PubKey())
}

// CheckPub implements [coz.PubChecker], erroring if `pub` is not the x
// coordinate of a point on secp256k1.
func (bip340Alg) CheckPub(pub coz.B64) error {
	if _, err := schnorr.ParsePubKey(pub); err != nil {
		return err
	}
	return nil
}

// Sign implements [coz.SigAlgImpl]. It signs `cad` as the 32 byte message.
// Signing is deterministic, following BIP-340 with zero auxiliary randomness.
func (bip340Alg) Sign(prv, cad coz.B64) (coz.B64, error) {
	k, err := parsePrv(prv)
	if err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(k, cad)
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

// Verify implements [coz.SigAlgImpl]. It requires a 64 byte `sig` with r less
// than the field prime and s less than the curve order, so each `sig` has one
// valid form.
func (bip340Alg) Verify(pub, cad, sig coz.B64) bool {
	pk, err := schnorr.ParsePubKey(pub)
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false
	}
	return s.Verify(cad, pk)
}

// init registers BIP340 with Coz.
func init() {
	coz.RegisterSigAlg(bip340Alg{})
}
