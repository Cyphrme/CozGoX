// Package ripemd160 registers the RIPEMD-160 hash algorithm with Coz. Import
// it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/ripemd160"
package ripemd160

import (
	"hash"

	"github.com/cyphrme/coz"
	"golang.org/x/crypto/ripemd160"
)

// RIPEMD160 is the RIPEMD-160 hash `alg`.
const RIPEMD160 coz.HshAlg = "RIPEMD-160"

// RIPEMD and RIPEMDFam are the genus and family of RIPEMD-160.
const (
	RIPEMD    coz.GenAlg = "RIPEMD"
	RIPEMDFam coz.FamAlg = "RIPEMD"
)

// ripemd160Alg implements [coz.HshAlgImpl] and [coz.StreamHasher] for
// RIPEMD-160.
type ripemd160Alg struct{}

// Params implements [coz.HshAlgImpl].
func (ripemd160Alg) Params() coz.Params {
	return coz.Params{
		Name: string(RIPEMD160), Genus: RIPEMD, Family: RIPEMDFam, HashSize: 20,
	}
}

// NewStreamHash implements [coz.StreamHasher].
func (ripemd160Alg) NewStreamHash() hash.Hash { return ripemd160.New() }

// Hash implements [coz.HshAlgImpl].
func (ripemd160Alg) Hash(msg []byte) (coz.B64, error) {
	d := ripemd160.New()
	d.Write(msg)
	return d.Sum(nil), nil
}

// init registers RIPEMD-160 with Coz.
func init() {
	coz.RegisterHshAlg(ripemd160Alg{})
}
