// Package hmac signs and verifies Coz messages with the HMAC algorithms HS256
// and HS512. Unlike the other CozGoX algorithm packages, it does not register
// its algorithms with [coz.RegisterSigAlg].
//
// HMAC is symmetric: verifying a `sig` needs the same secret that signed it.
// Coz passes [coz.Key.Pub] to verification, [coz.Key.Consistent] fills `pub`
// from `prv`, [coz.Key.Thumbprint] hashes `pub` into `tmb`, and
// [coz.Key.Revoke] puts `pub` in `pay`. Registering HMAC would therefore put
// the secret in `pub`, where it could be shared or published. So this package
// keeps the secret strictly in [coz.Key.Prv]: `pub` and `tmb` are always
// empty, and any key whose `pub` or `tmb` is set is rejected.
//
// Because the algorithms are not registered, [coz.Key.SignPay],
// [coz.Key.VerifyCoz], and [coz.NewKey] do not work with HMAC keys. Use
// [SignPay], [VerifyCoz], and [NewKey] from this package instead. Verification
// compares MACs in constant time with [hmac.Equal].
package hmac

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"hash"

	"github.com/cyphrme/coz"
)

// HMAC signing algs.
const (
	HS256 coz.SigAlg = "HS256"
	HS512 coz.SigAlg = "HS512"
)

// Errors returned by this package.
var (
	ErrUnknownAlg  = errors.New("hmac: unknown alg")
	ErrKey         = errors.New("hmac: key must have `prv` of the `alg` size and no `pub` or `tmb`")
	ErrRevoked     = errors.New("hmac: key is revoked")
	ErrAlgMismatch = errors.New("hmac: `pay.alg` does not match `key.alg`")
	ErrTmb         = errors.New("hmac: `pay.tmb` is set, but HMAC keys have no `tmb`")
)

// params returns the secret and MAC size and the hash function of alg, or
// false if alg is not an HMAC `alg`.
func params(alg coz.SigAlg) (size int, newHash func() hash.Hash, ok bool) {
	switch alg {
	case HS256:
		return 32, sha256.New, true
	case HS512:
		return 64, sha512.New, true
	}
	return 0, nil, false
}

// partner returns the hash `alg` that computes `cad` for alg.
func partner(alg coz.SigAlg) coz.HshAlg {
	if alg == HS512 {
		return coz.SHA512
	}
	return coz.SHA256
}

// checkKey returns the hash function for key, or an error if key is nil, has
// an unknown `alg`, has a `prv` of the wrong size, or has `pub` or `tmb` set.
func checkKey(key *coz.Key) (func() hash.Hash, error) {
	if key == nil {
		return nil, ErrKey
	}
	size, newHash, ok := params(coz.SigAlg(key.Alg))
	if !ok {
		return nil, ErrUnknownAlg
	}
	// A secret must never be in `pub`, so fail closed if `pub` is set.
	if len(key.Prv) != size || len(key.Pub) != 0 || len(key.Tmb) != 0 {
		return nil, ErrKey
	}
	return newHash, nil
}

// NewKey returns a new HMAC [coz.Key] for alg, HS256 or HS512, with a random
// secret in [coz.Key.Prv]. [coz.Key.Pub] and [coz.Key.Tmb] are left empty,
// because Coz derives `tmb` from `pub`, and `pub` must never hold the secret.
func NewKey(alg coz.SigAlg) (*coz.Key, error) {
	size, _, ok := params(alg)
	if !ok {
		return nil, ErrUnknownAlg
	}
	prv := make([]byte, size)
	if _, err := rand.Read(prv); err != nil {
		return nil, err
	}
	return &coz.Key{Alg: coz.SEAlg(alg), Prv: prv, Now: coz.Now()}, nil
}

// mac returns the HMAC of digest keyed with secret.
func mac(newHash func() hash.Hash, secret, digest coz.B64) coz.B64 {
	m := hmac.New(newHash, secret)
	m.Write(digest)
	return m.Sum(nil)
}

// Sign returns the HMAC of digest, typically [coz.Coz.Cad], keyed with
// [coz.Key.Prv].
func Sign(key *coz.Key, digest coz.B64) (coz.B64, error) {
	newHash, err := checkKey(key)
	if err != nil {
		return nil, err
	}
	return mac(newHash, key.Prv, digest), nil
}

// Verify reports whether sig is the HMAC of digest keyed with [coz.Key.Prv],
// comparing in constant time.
func Verify(key *coz.Key, digest, sig coz.B64) bool {
	newHash, err := checkKey(key)
	if err != nil {
		return false
	}
	size, _, _ := params(coz.SigAlg(key.Alg))
	if len(sig) != size {
		return false
	}
	return hmac.Equal(mac(newHash, key.Prv, digest), sig)
}

// SignPay signs pay and returns a new [coz.Coz] with [coz.Coz.Pay] and
// [coz.Coz.Sig] populated, like [coz.Key.SignPay]. `cad` is the hash of the
// compact `pay` with SHA-256 for HS256 or SHA-512 for HS512, and `sig` is the
// HMAC of `cad` keyed with [coz.Key.Prv]. If set, SignPay checks that
// `pay.alg` matches [coz.Key.Alg]. If [coz.Pay.Now] is non-zero, SignPay
// updates it to the current Unix timestamp before signing.
func SignPay(key *coz.Key, pay *coz.Pay) (*coz.Coz, error) {
	if _, err := checkKey(key); err != nil {
		return nil, err
	}
	if key.IsRevoked() {
		return nil, ErrRevoked
	}
	if pay == nil {
		return nil, coz.ErrMissingPay
	}
	if pay.Alg != "" && key.Alg != pay.Alg {
		return nil, ErrAlgMismatch
	}
	if len(pay.Tmb) != 0 {
		return nil, ErrTmb
	}
	if pay.Now != 0 {
		pay.Now = coz.Now()
	}
	b, err := coz.Marshal(pay)
	if err != nil {
		return nil, err
	}
	cad, err := coz.Hash(partner(coz.SigAlg(key.Alg)), b)
	if err != nil {
		return nil, err
	}
	sig, err := Sign(key, cad)
	if err != nil {
		return nil, err
	}
	return &coz.Coz{Pay: b, Sig: sig}, nil
}

// VerifyCoz verifies [coz.Coz.Pay] with [coz.Coz.Sig], like [coz.Key.VerifyCoz].
// It checks that `pay.alg`, if set, matches [coz.Key.Alg], that `pay.tmb` is
// not set, and that [coz.Coz.Cad] and [coz.Coz.Czd], if set, match `pay` and
// `sig`. It then checks that `sig` is the HMAC of `cad` keyed with
// [coz.Key.Prv].
func VerifyCoz(key *coz.Key, cz *coz.Coz) (bool, error) {
	if _, err := checkKey(key); err != nil {
		return false, err
	}
	if cz == nil || cz.Pay == nil {
		return false, coz.ErrMissingPay
	}
	p := new(coz.Pay)
	if err := json.Unmarshal(cz.Pay, p); err != nil {
		return false, err
	}
	if p.Alg != "" && key.Alg != p.Alg {
		return false, ErrAlgMismatch
	}
	if len(p.Tmb) != 0 {
		return false, ErrTmb
	}

	b := jsontext.Value(bytes.Clone(cz.Pay))
	if err := b.Compact(); err != nil {
		return false, err
	}
	h := partner(coz.SigAlg(key.Alg))
	cad, err := coz.Hash(h, b)
	if err != nil {
		return false, err
	}
	if len(cz.Cad) != 0 && !bytes.Equal(cz.Cad, cad) {
		return false, errors.New("hmac: `cad` does not match `pay`")
	}
	if len(cz.Czd) != 0 {
		czd, err := coz.GenCzd(h, cad, cz.Sig)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(cz.Czd, czd) {
			return false, errors.New("hmac: `czd` does not match `cad` and `sig`")
		}
	}
	return Verify(key, cad, cz.Sig), nil
}
