// Package mldsa registers the standalone ML-DSA signing algorithms MLDSA44,
// MLDSA65, and MLDSA87, and the RFC 10073 composite algorithms
// MLDSA44-Ed25519 and MLDSA87-Ed448, with Coz. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/mldsa"
package mldsa

import (
	"crypto/ed25519"
	cryptomldsa "crypto/mldsa"
	"crypto/sha512"

	"crypto/sha3"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cyphrme/coz"
)

// Standalone ML-DSA and composite ML-DSA signing algs.
const (
	MLDSA44        coz.SigAlg = "MLDSA44"
	MLDSA65        coz.SigAlg = "MLDSA65"
	MLDSA87        coz.SigAlg = "MLDSA87"
	MLDSA44Ed25519 coz.SigAlg = "MLDSA44-Ed25519"
	MLDSA87Ed448   coz.SigAlg = "MLDSA87-Ed448"
)

// MLDSA is the genus of the standalone ML-DSA algs, and Lattice is their
// family.
const (
	MLDSA   coz.GenAlg = "MLDSA"
	Lattice coz.FamAlg = "Lattice"
)

const (
	seedSize        = cryptomldsa.PrivateKeySize // 32
	ed25519SeedSize = ed25519.SeedSize           // 32
	ed25519PubSize  = ed25519.PublicKeySize
	ed25519SigSize  = ed25519.SignatureSize
	ed448SeedSize   = ed448.SeedSize      // 57
	ed448PubSize    = ed448.PublicKeySize // 57
	ed448SigSize    = ed448.SignatureSize // 114

	// prefix and the labels bind both halves of a composite to that composite,
	// so neither half verifies as a plain signature of `cad` or in another
	// composite.
	prefix         = "CompositeAlgorithmSignatures2025"
	label44Ed25519 = "COMPSIG-MLDSA44-Ed25519-SHA512"
	label87Ed448   = "COMPSIG-MLDSA87-Ed448-SHAKE256"
)

// tradAlg is the traditional half of a composite.
type tradAlg int

const (
	tradEd25519 tradAlg = iota
	tradEd448
)

// tradSizes returns the seed, `pub`, and `sig` sizes of the traditional half.
func (t tradAlg) tradSizes() (seed, pub, sig int) {
	if t == tradEd448 {
		return ed448SeedSize, ed448PubSize, ed448SigSize
	}
	return ed25519SeedSize, ed25519PubSize, ed25519SigSize
}

// mldsaAlg implements [coz.SigAlgImpl] for a standalone ML-DSA `alg`.
type mldsaAlg struct {
	name   coz.SigAlg
	params cryptomldsa.Parameters
}

// Params implements [coz.SigAlgImpl].
func (a mldsaAlg) Params() coz.Params {
	return coz.Params{
		Name: string(a.name), Genus: MLDSA, Family: Lattice, Hash: coz.SHAKE256,
		PubSize: a.params.PublicKeySize(), PrvSize: seedSize,
		SigSize: a.params.SignatureSize(),
	}
}

// Generate implements [coz.SigAlgImpl], returning the 32 byte seed as `prv`.
func (a mldsaAlg) Generate() (prv, pub coz.B64, err error) {
	k, err := cryptomldsa.GenerateKey(a.params)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// Pub implements [coz.SigAlgImpl], returning `pub` for the seed `prv`, or nil
// if `prv` is invalid.
func (a mldsaAlg) Pub(prv coz.B64) coz.B64 {
	k, err := cryptomldsa.NewPrivateKey(a.params, prv)
	if err != nil {
		return nil
	}
	return k.PublicKey().Bytes()
}

// Sign implements [coz.SigAlgImpl]. It signs `cad` as the message with an
// empty context. Signing is hedged, so signing the same `cad` twice gives
// different sigs.
func (a mldsaAlg) Sign(prv, cad coz.B64) (coz.B64, error) {
	k, err := cryptomldsa.NewPrivateKey(a.params, prv)
	if err != nil {
		return nil, err
	}
	return k.Sign(nil, cad, nil)
}

// Verify implements [coz.SigAlgImpl].
func (a mldsaAlg) Verify(pub, cad, sig coz.B64) bool {
	k, err := cryptomldsa.NewPublicKey(a.params, pub)
	if err != nil {
		return false
	}
	return cryptomldsa.Verify(k, cad, sig, nil) == nil
}

// compositeAlg implements [coz.SigAlgImpl] for an RFC 10073 composite of
// ML-DSA and a traditional alg. `pub`, `prv` and `sig` are the ML-DSA part
// followed by the traditional part, at fixed offsets.
type compositeAlg struct {
	name   coz.SigAlg
	params cryptomldsa.Parameters
	trad   tradAlg
	label  string
	hash   coz.HshAlg
}

// Params implements [coz.SigAlgImpl].
func (a compositeAlg) Params() coz.Params {
	seed, pub, sig := a.trad.tradSizes()
	return coz.Params{
		Name: string(a.name), Genus: coz.CompositeMLDSA, Family: coz.Composite,
		Hash:    a.hash,
		PubSize: a.params.PublicKeySize() + pub,
		PrvSize: seedSize + seed,
		SigSize: a.params.SignatureSize() + sig,
	}
}

// message returns the RFC 10073 message representative M' for `cad`:
// Prefix || Label || len(ctx) || ctx || PH(`cad`), with an empty ctx.
func (a compositeAlg) message(cad coz.B64) []byte {
	var ph []byte
	if a.trad == tradEd448 {
		ph = sha3.SumSHAKE256(cad, 64) // SHAKE256/64, as RFC 10073 specifies.
	} else {
		sum := sha512.Sum512(cad)
		ph = sum[:]
	}
	// Performance: size m once so the appends never regrow it.
	m := make([]byte, 0, len(prefix)+len(a.label)+1+len(ph))
	m = append(m, prefix...)
	m = append(m, a.label...)
	m = append(m, 0) // len(ctx)
	return append(m, ph...)
}

// opts passes the label as the ML-DSA context, as RFC 10073 requires.
func (a compositeAlg) opts() *cryptomldsa.Options {
	return &cryptomldsa.Options{Context: a.label}
}

// Generate implements [coz.SigAlgImpl], returning `prv` (both seeds) and
// `pub` (both public keys).
func (a compositeAlg) Generate() (prv, pub coz.B64, err error) {
	k, err := cryptomldsa.GenerateKey(a.params)
	if err != nil {
		return nil, nil, err
	}
	if a.trad == tradEd448 {
		p, s, err := ed448.GenerateKey(nil)
		if err != nil {
			return nil, nil, err
		}
		// circl's private key is seed || `pub`. The 57 byte seed is the `prv`.
		return append(k.Bytes(), s[:ed448SeedSize]...), append(k.PublicKey().Bytes(), p...), nil
	}
	p, s, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return append(k.Bytes(), s.Seed()...), append(k.PublicKey().Bytes(), p...), nil
}

// tradPub returns the traditional `pub` for the traditional seed, or nil if
// the seed is the wrong length.
func (a compositeAlg) tradPub(seed coz.B64) coz.B64 {
	if a.trad == tradEd448 {
		if len(seed) != ed448SeedSize {
			return nil
		}
		return []byte(ed448.NewKeyFromSeed(seed)[ed448SeedSize:])
	}
	return []byte(ed25519.NewKeyFromSeed(seed)[ed25519.SeedSize:])
}

// Pub implements [coz.SigAlgImpl], returning `pub` for the two seeds in
// `prv`, or nil if `prv` is invalid.
func (a compositeAlg) Pub(prv coz.B64) coz.B64 {
	if len(prv) != a.Params().PrvSize {
		return nil
	}
	k, err := cryptomldsa.NewPrivateKey(a.params, prv[:seedSize])
	if err != nil {
		return nil
	}
	return append(k.PublicKey().Bytes(), a.tradPub(prv[seedSize:])...)
}

// Sign implements [coz.SigAlgImpl]. It signs M' with both halves of `prv`.
// ML-DSA signing is hedged, so signing the same `cad` twice gives different
// sigs.
func (a compositeAlg) Sign(prv, cad coz.B64) (coz.B64, error) {
	p := a.Params()
	if len(prv) != p.PrvSize {
		return nil, coz.ErrKey
	}
	k, err := cryptomldsa.NewPrivateKey(a.params, prv[:seedSize])
	if err != nil {
		return nil, err
	}
	m := a.message(cad)
	pq, err := k.Sign(nil, m, a.opts())
	if err != nil {
		return nil, err
	}
	var trad []byte
	if a.trad == tradEd448 {
		trad = ed448.Sign(ed448.NewKeyFromSeed(prv[seedSize:]), m, "")
	} else {
		trad = ed25519.Sign(ed25519.NewKeyFromSeed(prv[seedSize:]), m)
	}
	return append(pq, trad...), nil
}

// Verify implements [coz.SigAlgImpl]. It verifies both halves of `sig` over
// M' and requires both to pass.
func (a compositeAlg) Verify(pub, cad, sig coz.B64) bool {
	p := a.Params()
	if len(pub) != p.PubSize || len(sig) != p.SigSize {
		return false
	}
	pqPub := a.params.PublicKeySize()
	pqSig := a.params.SignatureSize()
	m := a.message(cad)
	if a.trad == tradEd448 {
		if !ed448.Verify(ed448.PublicKey(pub[pqPub:]), m, sig[pqSig:], "") {
			return false
		}
	} else if !ed25519.Verify(ed25519.PublicKey(pub[pqPub:]), m, sig[pqSig:]) {
		return false
	}
	k, err := cryptomldsa.NewPublicKey(a.params, pub[:pqPub])
	if err != nil {
		return false
	}
	return cryptomldsa.Verify(k, m, sig[:pqSig], a.opts()) == nil
}

// init registers the ML-DSA and composite algs with Coz.
func init() {
	coz.RegisterSigAlg(mldsaAlg{MLDSA44, cryptomldsa.MLDSA44()})
	coz.RegisterSigAlg(mldsaAlg{MLDSA65, cryptomldsa.MLDSA65()})
	coz.RegisterSigAlg(mldsaAlg{MLDSA87, cryptomldsa.MLDSA87()})
	coz.RegisterSigAlg(compositeAlg{
		name: MLDSA44Ed25519, params: cryptomldsa.MLDSA44(), trad: tradEd25519,
		label: label44Ed25519, hash: coz.SHA512,
	})
	coz.RegisterSigAlg(compositeAlg{
		name: MLDSA87Ed448, params: cryptomldsa.MLDSA87(), trad: tradEd448,
		label: label87Ed448, hash: coz.SHAKE256,
	})
}
