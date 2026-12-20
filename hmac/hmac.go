// Package hmac registers the HMAC signing algorithms HS256 and HS512 with
// Coz as symmetric signing algs. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/hmac"
//
// HMAC is symmetric: signing and verifying a `sig` both use the secret
// `prv`. Coz keeps the secret in [coz.Key.Prv], and [coz.Key.Pub] is always
// empty; a symmetric key with `pub` set is rejected. `prv` must be high
// entropy (generated with a CSPRNG), since symmetric `tmb` is derived from
// the secret. Once imported, HMAC keys work natively with [coz.NewKey],
// [coz.NewSigningKey], and the [coz.Key] methods, such as [coz.Key.Sign],
// [coz.Key.Verify], [coz.Key.SignPay], [coz.Key.VerifyCoz],
// [coz.Key.Thumbprint], and [coz.Key.Revoke]. Verification compares MACs in
// constant time with [hmac.Equal].
package hmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"hash"

	"github.com/cyphrme/coz"
)

// HMAC signing algs.
const (
	HS256 coz.SigAlg = "HS256"
	HS512 coz.SigAlg = "HS512"
)

// HMAC is the genus of HS256 and HS512, in the SHA family.
const HMAC coz.GenAlg = "HMAC"

// hmacAlg implements [coz.SymSigAlgImpl] for one HMAC `alg`.
type hmacAlg struct {
	newHash func() hash.Hash
}

// mac returns the HMAC of digest keyed with prv.
func mac(newHash func() hash.Hash, prv, digest coz.B64) coz.B64 {
	m := hmac.New(newHash, prv)
	m.Write(digest)
	return m.Sum(nil)
}

// Sign implements [coz.SymSigAlgImpl]. `sig` is the HMAC of digest keyed
// with `prv`.
func (h hmacAlg) Sign(prv, digest coz.B64) (coz.B64, error) {
	return mac(h.newHash, prv, digest), nil
}

// Verify implements [coz.SymSigAlgImpl]. It compares the HMAC of digest keyed
// with `prv` to `sig` in constant time.
func (h hmacAlg) Verify(prv, digest, sig coz.B64) bool {
	return hmac.Equal(mac(h.newHash, prv, digest), sig)
}

// init registers HS256 and HS512 with Coz.
func init() {
	coz.RegisterSymSigAlg(HS256, coz.SymSigAlgParams{
		Family: coz.SHA, Genus: HMAC, Hash: coz.SHA256, PrvSize: 32, SigSize: 32,
	}, hmacAlg{sha256.New})
	coz.RegisterSymSigAlg(HS512, coz.SymSigAlgParams{
		Family: coz.SHA, Genus: HMAC, Hash: coz.SHA512, PrvSize: 64, SigSize: 64,
	}, hmacAlg{sha512.New})
}
