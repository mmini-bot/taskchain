package keys

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"strconv"
	"strings"
)

// Encrypted seed file format, version 2 (exactly seven ASCII lines, LF line
// endings):
//
//	taskchain-ed25519-seed-v2
//	kdf pbkdf2-hmac-sha256
//	iter <decimal iteration count>
//	salt <32 lowercase hex digits, 16 random bytes>
//	cipher aes-256-gcm
//	nonce <24 lowercase hex digits, 12 random bytes>
//	ct <96 lowercase hex digits, AES-256-GCM(seed||tag), 48 bytes>
//
// The associated data for AES-256-GCM is the header: the bytes of the first
// six lines including the final LF of the nonce line. The 32-byte seed is
// encrypted as 32 bytes of plaintext, yielding 32 bytes of ciphertext plus the
// 16-byte GCM tag. PBKDF2-HMAC-SHA256 derives the 32-byte AES key from the
// passphrase and the per-file 16-byte salt.
//
// Parameters are written in the file: readers accept kdf
// "pbkdf2-hmac-sha256", cipher "aes-256-gcm" and an iteration count between
// 100000 and 10000000 inclusive; anything else is rejected as unsupported.
// keygen writes 600000 iterations. Files are written with mode 0600 and the
// same permission rule as version 1 applies on load.
const (
	EncryptedHeader   = "taskchain-ed25519-seed-v2"
	EncryptedKDF      = "pbkdf2-hmac-sha256"
	EncryptedCipher   = "aes-256-gcm"
	DefaultIterations = 600000
	MinIterations     = 100000
	MaxIterations     = 10000000
	SaltSize          = 16
	nonceSize         = 12
	aeadTagSize       = 16
)

// ErrPassphraseRequired is returned when an encrypted seed file is loaded
// without a passphrase.
var ErrPassphraseRequired = errors.New("keys: encrypted seed file requires a passphrase")

// ErrWrongPassphrase is returned when decryption or authentication of an
// encrypted seed file fails. A wrong passphrase and a corrupted ciphertext are
// indistinguishable.
var ErrWrongPassphrase = errors.New("keys: wrong passphrase or corrupted encrypted seed file")

// pbkdf2Key derives a key of keyLen bytes using PBKDF2-HMAC with the given
// hash constructor, as specified in RFC 8018 section 5.2.
func pbkdf2Key(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:4])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	return pbkdf2Key(password, salt, iter, keyLen, sha256.New)
}

// SaveEncrypted writes k to path in the version-2 encrypted seed file format
// with mode 0600, encrypting the 32-byte seed under passphrase.
func SaveEncrypted(path string, k *Key, passphrase []byte) error {
	data, err := EncodeEncrypted(k, passphrase, DefaultIterations)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// EncodeEncrypted returns the version-2 encrypted seed file bytes for k using
// a fresh random salt and nonce and the given PBKDF2 iteration count.
func EncodeEncrypted(k *Key, passphrase []byte, iterations int) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("keys: passphrase must not be empty")
	}
	if iterations < MinIterations || iterations > MaxIterations {
		return nil, fmt.Errorf("keys: iteration count %d out of supported range %d..%d", iterations, MinIterations, MaxIterations)
	}
	var salt [SaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := pbkdf2SHA256(passphrase, salt[:], iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := EncryptedHeader + "\n" +
		"kdf " + EncryptedKDF + "\n" +
		"iter " + strconv.Itoa(iterations) + "\n" +
		"salt " + hex.EncodeToString(salt[:]) + "\n" +
		"cipher " + EncryptedCipher + "\n" +
		"nonce " + hex.EncodeToString(nonce[:]) + "\n"
	ct := gcm.Seal(nil, nonce[:], k.seed[:], []byte(header))
	return []byte(header + "ct " + hex.EncodeToString(ct) + "\n"), nil
}

// ParseEncryptedSeedFile parses and decrypts a version-2 encrypted seed file.
func ParseEncryptedSeedFile(data, passphrase []byte) (*Key, error) {
	params, err := parseEncryptedHeader(data)
	if err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	key := pbkdf2SHA256(passphrase, params.salt[:], params.iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	seed, err := gcm.Open(nil, params.nonce[:], params.ciphertext, params.header)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	if len(seed) != SeedSize {
		return nil, errors.New("keys: decrypted seed has wrong length")
	}
	return FromSeed(seed)
}

type encryptedParams struct {
	header     []byte
	iterations int
	salt       [SaltSize]byte
	nonce      [nonceSize]byte
	ciphertext []byte
}

func parseEncryptedHeader(data []byte) (*encryptedParams, error) {
	if !bytes.HasPrefix(data, []byte(EncryptedHeader+"\n")) {
		return nil, errors.New("keys: missing taskchain-ed25519-seed-v2 header")
	}
	// Strict line structure: seven lines, last byte LF, no CR or extra lines.
	if len(data) == 0 || data[len(data)-1] != '\n' || bytes.IndexByte(data, '\r') >= 0 {
		return nil, errors.New("keys: encrypted seed file must be LF-terminated ASCII lines")
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if len(lines) != 7 {
		return nil, errors.New("keys: encrypted seed file must have exactly 7 lines")
	}
	if lines[0] != EncryptedHeader {
		return nil, errors.New("keys: missing taskchain-ed25519-seed-v2 header")
	}
	const (
		kdfPrefix    = "kdf "
		iterPrefix   = "iter "
		saltPrefix   = "salt "
		cipherPrefix = "cipher "
		noncePrefix  = "nonce "
		ctPrefix     = "ct "
	)
	if !strings.HasPrefix(lines[1], kdfPrefix) {
		return nil, errors.New("keys: missing kdf line")
	}
	if kdf := strings.TrimPrefix(lines[1], kdfPrefix); kdf != EncryptedKDF {
		return nil, fmt.Errorf("keys: unsupported kdf %q", kdf)
	}
	if !strings.HasPrefix(lines[2], iterPrefix) {
		return nil, errors.New("keys: missing iter line")
	}
	iterStr := strings.TrimPrefix(lines[2], iterPrefix)
	if iterStr == "" || strings.HasPrefix(iterStr, "0") || strings.HasPrefix(iterStr, "+") || strings.HasPrefix(iterStr, "-") {
		return nil, fmt.Errorf("keys: malformed iteration count %q", iterStr)
	}
	iter, err := strconv.Atoi(iterStr)
	if err != nil {
		return nil, fmt.Errorf("keys: malformed iteration count %q", iterStr)
	}
	if iter < MinIterations || iter > MaxIterations {
		return nil, fmt.Errorf("keys: unsupported iteration count %d (supported %d..%d)", iter, MinIterations, MaxIterations)
	}
	if !strings.HasPrefix(lines[3], saltPrefix) {
		return nil, errors.New("keys: missing salt line")
	}
	saltHex := strings.TrimPrefix(lines[3], saltPrefix)
	salt, err := decodeLowerHex(saltHex, SaltSize)
	if err != nil {
		return nil, fmt.Errorf("keys: bad salt: %v", err)
	}
	if !strings.HasPrefix(lines[4], cipherPrefix) {
		return nil, errors.New("keys: missing cipher line")
	}
	if c := strings.TrimPrefix(lines[4], cipherPrefix); c != EncryptedCipher {
		return nil, fmt.Errorf("keys: unsupported cipher %q", c)
	}
	if !strings.HasPrefix(lines[5], noncePrefix) {
		return nil, errors.New("keys: missing nonce line")
	}
	nonceHex := strings.TrimPrefix(lines[5], noncePrefix)
	nonce, err := decodeLowerHex(nonceHex, nonceSize)
	if err != nil {
		return nil, fmt.Errorf("keys: bad nonce: %v", err)
	}
	if !strings.HasPrefix(lines[6], ctPrefix) {
		return nil, errors.New("keys: missing ct line")
	}
	ctHex := strings.TrimPrefix(lines[6], ctPrefix)
	ct, err := decodeLowerHex(ctHex, SeedSize+aeadTagSize)
	if err != nil {
		return nil, fmt.Errorf("keys: bad ciphertext: %v", err)
	}
	p := &encryptedParams{
		header:     []byte(strings.Join(lines[:6], "\n") + "\n"),
		iterations: iter,
		ciphertext: ct,
	}
	copy(p.salt[:], salt)
	copy(p.nonce[:], nonce)
	return p, nil
}

func decodeLowerHex(s string, wantBytes int) ([]byte, error) {
	if len(s) != 2*wantBytes {
		return nil, fmt.Errorf("want %d lowercase hex digits, got %d", 2*wantBytes, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("not lowercase hex")
		}
	}
	return hex.DecodeString(s)
}

// LoadWithPassphrase reads a version-1 plaintext seed file or a version-2
// encrypted seed file, refusing insecure permissions. For version 1 the
// passphrase may be nil and is ignored. For version 2, passphrase must be
// non-empty; a wrong passphrase fails with ErrWrongPassphrase.
func LoadWithPassphrase(path string, passphrase []byte) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("keys: seed file %s has insecure mode %04o (group/other permission bits must be clear; 0600 or stricter)", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte(EncryptedHeader+"\n")) {
		return ParseEncryptedSeedFile(data, passphrase)
	}
	return ParseSeedFile(data)
}
