// Package keys handles taskchain Ed25519 party keys and their seed files.
//
// Seed file format, version 1 (exactly two lines, ASCII, LF line endings):
//
//	taskchain-ed25519-seed-v1\n
//	<64 lowercase hex digits of the 32-byte Ed25519 seed>\n
//
// Version 2 is passphrase-encrypted; see encrypted.go for the exact format
// ("taskchain-ed25519-seed-v2": PBKDF2-HMAC-SHA256 with a per-file 16-byte
// salt and versioned parameters, then AES-256-GCM over the 32-byte seed with
// the file header as associated data). LoadWithPassphrase reads either
// version; Load reads version 1 only and reports ErrPassphraseRequired for a
// version-2 file. keygen -passphrase-file writes version 2.
//
// No other header, whitespace, CR, or extra line is accepted. Files are
// written with mode 0600. Load accepts any mode at least as strict as 0600:
// it rejects every mode with any group or other permission bit set (077
// denied), while accepting e.g. 0600, 0400 and 0000. The owner write bit is
// not required by Load.
//
// Verification rejects small-order public keys, non-canonical point
// encodings, small-order R values, and non-canonical (S >= L) scalars.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
)

const (
	seedHeader = "taskchain-ed25519-seed-v1"
	SeedSize   = 32
)

// Key is an Ed25519 signing key.
type Key struct {
	seed [SeedSize]byte
	priv ed25519.PrivateKey
	pub  [32]byte
}

// Generate returns a fresh key with a seed from crypto/rand.
func Generate() (*Key, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return FromSeed(seed[:])
}

// FromSeed builds a key from a 32-byte Ed25519 seed.
func FromSeed(seed []byte) (*Key, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("keys: seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	k := &Key{}
	copy(k.seed[:], seed)
	k.priv = ed25519.NewKeyFromSeed(k.seed[:])
	copy(k.pub[:], k.priv[32:])
	return k, nil
}

// Seed returns the 32-byte seed.
func (k *Key) Seed() [SeedSize]byte { return k.seed }

// Public returns the 32-byte public key.
func (k *Key) Public() [32]byte { return k.pub }

// PublicBytes returns the public key as a slice.
func (k *Key) PublicBytes() []byte { return append([]byte(nil), k.pub[:]...) }

// Sign returns the 64-byte Ed25519 signature of msg.
func (k *Key) Sign(msg []byte) []byte {
	return ed25519.Sign(k.priv, msg)
}

// Verify reports whether sig is a strict, canonical Ed25519 signature of msg
// under pub.
func (k *Key) Verify(msg, sig []byte) bool {
	return Verify(k.pub[:], msg, sig)
}

// Verify reports whether sig is a strict, canonical Ed25519 signature of msg
// under the 32-byte public key pub.
func Verify(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if !validPointEncoding(pub) || isSmallOrder(pub) {
		return false
	}
	if !validPointEncoding(sig[:32]) || isSmallOrder(sig[:32]) {
		return false
	}
	if !canonicalScalar(sig[32:]) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// Save writes k to path in the version-1 seed file format with mode 0600.
func Save(path string, k *Key) error {
	content := []byte(seedHeader + "\n" + hex.EncodeToString(k.seed[:]) + "\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Load reads a seed file with no passphrase, refusing insecure permissions
// (any group or other permission bit set) or a malformed format. Version-1
// plaintext files load normally; a version-2 encrypted file returns
// ErrPassphraseRequired (use LoadWithPassphrase).
func Load(path string) (*Key, error) {
	return LoadWithPassphrase(path, nil)
}

// ParseSeedFile parses the exact version-1 seed file format.
func ParseSeedFile(data []byte) (*Key, error) {
	wantPrefix := seedHeader + "\n"
	if !bytes.HasPrefix(data, []byte(wantPrefix)) {
		return nil, errors.New("keys: missing taskchain-ed25519-seed-v1 header")
	}
	rest := data[len(wantPrefix):]
	if len(rest) != 2*SeedSize+1 || rest[len(rest)-1] != '\n' {
		return nil, errors.New("keys: seed line must be 64 lowercase hex digits followed by LF")
	}
	hexPart := rest[:2*SeedSize]
	for _, c := range hexPart {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("keys: seed must be lowercase hex")
		}
	}
	seed, err := hex.DecodeString(string(hexPart))
	if err != nil {
		return nil, err
	}
	return FromSeed(seed)
}

// --- strict Ed25519 point and scalar checks ---

// canonicalScalar reports whether the 32-byte little-endian scalar s is
// canonical, i.e. strictly less than the group order L.
func canonicalScalar(s []byte) bool {
	if len(s) != 32 {
		return false
	}
	// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
	l := [32]byte{
		0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
		0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
	}
	for i := 31; i >= 0; i-- {
		if s[i] < l[i] {
			return true
		}
		if s[i] > l[i] {
			return false
		}
	}
	return false // equal to L is not canonical
}

var (
	curveP = mustBig("57896044618658097711785492504343953926634992332820282019728792003956564819949") // 2^255 - 19
	curveD = func() *big.Int {
		num := big.NewInt(-121665)
		den := big.NewInt(121666)
		den.ModInverse(den, curveP)
		num.Mul(num, den)
		num.Mod(num, curveP)
		return num
	}()
)

func mustBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad integer constant")
	}
	return v
}

func modP(x *big.Int) *big.Int {
	r := new(big.Int).Mod(x, curveP)
	if r.Sign() < 0 {
		r.Add(r, curveP)
	}
	return r
}

// decompressPoint decodes a compressed Edwards point. It rejects non-canonical
// encodings (y >= p, and x == 0 with the sign bit set).
func decompressPoint(enc []byte) (x, y *big.Int, ok bool) {
	if len(enc) != 32 {
		return nil, nil, false
	}
	buf := append([]byte(nil), enc...)
	sign := buf[31] >> 7
	buf[31] &= 0x7f
	// little-endian y
	le := make([]byte, 32)
	for i := 0; i < 32; i++ {
		le[31-i] = buf[i]
	}
	y = new(big.Int).SetBytes(le)
	if y.Cmp(curveP) >= 0 {
		return nil, nil, false
	}
	// x^2 = (y^2 - 1) / (d*y^2 + 1)
	y2 := modP(new(big.Int).Mul(y, y))
	u := modP(new(big.Int).Sub(y2, big.NewInt(1)))
	v := modP(new(big.Int).Add(new(big.Int).Mul(curveD, y2), big.NewInt(1)))
	vinv := new(big.Int).ModInverse(v, curveP)
	if vinv == nil {
		return nil, nil, false
	}
	x2 := modP(new(big.Int).Mul(u, vinv))
	x = new(big.Int).ModSqrt(x2, curveP)
	if x == nil {
		return nil, nil, false
	}
	if x.Sign() == 0 && sign == 1 {
		return nil, nil, false
	}
	if byte(x.Bit(0)) != sign {
		x.Sub(curveP, x)
	}
	return x, y, true
}

func validPointEncoding(enc []byte) bool {
	_, _, ok := decompressPoint(enc)
	return ok
}

func isIdentity(x, y *big.Int) bool {
	return x.Sign() == 0 && y.Cmp(big.NewInt(1)) == 0
}

// edwardsAdd adds two affine twisted Edwards points (a = -1).
func edwardsAdd(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	// x3 = (x1*y2 + y1*x2) / (1 + d*x1*x2*y1*y2)
	// y3 = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)
	p := curveP
	one := big.NewInt(1)
	x1y2 := modP(new(big.Int).Mul(x1, y2))
	y1x2 := modP(new(big.Int).Mul(y1, x2))
	numX := modP(new(big.Int).Add(x1y2, y1x2))

	y1y2 := modP(new(big.Int).Mul(y1, y2))
	x1x2 := modP(new(big.Int).Mul(x1, x2))
	numY := modP(new(big.Int).Add(y1y2, x1x2))

	prod := modP(new(big.Int).Mul(x1x2, y1y2))
	dprod := modP(new(big.Int).Mul(curveD, prod))

	denX := modP(new(big.Int).Add(one, dprod))
	denY := modP(new(big.Int).Sub(one, dprod))
	invX := new(big.Int).ModInverse(denX, p)
	invY := new(big.Int).ModInverse(denY, p)
	if invX == nil || invY == nil {
		return nil, nil
	}
	x3 := modP(new(big.Int).Mul(numX, invX))
	y3 := modP(new(big.Int).Mul(numY, invY))
	return x3, y3
}

// isSmallOrder reports whether the compressed point has order dividing 8.
func isSmallOrder(enc []byte) bool {
	x, y, ok := decompressPoint(enc)
	if !ok {
		return true // invalid encodings are rejected too
	}
	// Compute 8 * P by three doublings with generic addition.
	for i := 0; i < 3; i++ {
		var okAdd bool
		x, y, okAdd = func() (*big.Int, *big.Int, bool) {
			xn, yn := edwardsAdd(x, y, x, y)
			if xn == nil {
				return nil, nil, false
			}
			return xn, yn, true
		}()
		if !okAdd {
			return true
		}
	}
	return isIdentity(x, y)
}
