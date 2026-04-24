package jasypt

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
)

// PBEAlgorithm defines a Password-Based Encryption algorithm.
type PBEAlgorithm struct {
	Name      string
	KeyDerive KeyDerivationType
	HashFunc  func() hash.Hash
	KeyLen    int // cipher key length in bytes
	IvLen     int // cipher IV length in bytes (= block size)
	BlockSize int // cipher block size
}

// KeyDerivationType indicates which key derivation function to use.
type KeyDerivationType int

const (
	// PBKDF1 is PKCS#5 v1.5 key derivation: DK = H^c(password || salt)
	PBKDF1 KeyDerivationType = iota
	// PBKDF2HMAC is PKCS#5 v2.0 key derivation using HMAC
	PBKDF2HMAC
	// PKCS12KDF is PKCS#12 key derivation (used by PBEWithSHA1AndDESede, PBEWithSHA1AndRC2_40, etc.)
	PKCS12KDF
)

var algorithms = map[string]*PBEAlgorithm{
	"PBEWITHMD5ANDDES": {
		Name:      "PBEWithMD5AndDES",
		KeyDerive: PBKDF1,
		HashFunc:  md5.New,
		KeyLen:    des.BlockSize, // 8
		IvLen:     des.BlockSize, // 8
		BlockSize: des.BlockSize, // 8
	},
	"PBEWITHMD5ANDTRIPLEDES": {
		Name:      "PBEWithMD5AndTripleDES",
		KeyDerive: PBKDF1,
		HashFunc:  md5.New,
		KeyLen:    24, // Triple DES key = 24 bytes
		IvLen:     8,  // Triple DES block = 8 bytes
		BlockSize: 8,
	},
	"PBEWITHSHA1ANDDESEDE": {
		Name:      "PBEWithSHA1AndDESede",
		KeyDerive: PKCS12KDF,
		HashFunc:  sha1.New,
		KeyLen:    24, // Triple DES key = 24 bytes
		IvLen:     8,  // Triple DES block = 8 bytes
		BlockSize: 8,
	},
	"PBEWITHSHA1ANDRC2_40": {
		Name:      "PBEWithSHA1AndRC2_40",
		KeyDerive: PKCS12KDF,
		HashFunc:  sha1.New,
		KeyLen:    5, // RC2 40-bit key = 5 bytes
		IvLen:     8, // RC2 block = 8 bytes
		BlockSize: 8,
	},
	"PBEWITHSHA1ANDRC2_128": {
		Name:      "PBEWithSHA1AndRC2_128",
		KeyDerive: PKCS12KDF,
		HashFunc:  sha1.New,
		KeyLen:    16, // RC2 128-bit key = 16 bytes
		IvLen:     8,  // RC2 block = 8 bytes
		BlockSize: 8,
	},
	"PBEWITHSHA1ANDRC4_40": {
		Name:      "PBEWithSHA1AndRC4_40",
		KeyDerive: PKCS12KDF,
		HashFunc:  sha1.New,
		KeyLen:    5, // RC4 40-bit key = 5 bytes
		IvLen:     0, // RC4 is stream cipher, no IV/block
		BlockSize: 0,
	},
	"PBEWITHSHA1ANDRC4_128": {
		Name:      "PBEWithSHA1AndRC4_128",
		KeyDerive: PKCS12KDF,
		HashFunc:  sha1.New,
		KeyLen:    16, // RC4 128-bit key = 16 bytes
		IvLen:     0,  // RC4 is stream cipher, no IV/block
		BlockSize: 0,
	},
	"PBEWITHHMACSHA1ANDAES_128": {
		Name:      "PBEWithHMACSHA1AndAES_128",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha1.New,
		KeyLen:    16, // AES-128 key = 16 bytes
		IvLen:     16, // AES block = 16 bytes
		BlockSize: 16,
	},
	"PBEWITHHMACSHA1ANDAES_256": {
		Name:      "PBEWithHMACSHA1AndAES_256",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha1.New,
		KeyLen:    32, // AES-256 key = 32 bytes
		IvLen:     16, // AES block = 16 bytes
		BlockSize: 16,
	},
	"PBEWITHHMACSHA224ANDAES_128": {
		Name:      "PBEWithHMACSHA224AndAES_128",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha256.New224,
		KeyLen:    16,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA224ANDAES_256": {
		Name:      "PBEWithHMACSHA224AndAES_256",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha256.New224,
		KeyLen:    32,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA256ANDAES_128": {
		Name:      "PBEWithHMACSHA256AndAES_128",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha256.New,
		KeyLen:    16,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA256ANDAES_256": {
		Name:      "PBEWithHMACSHA256AndAES_256",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha256.New,
		KeyLen:    32,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA384ANDAES_128": {
		Name:      "PBEWithHMACSHA384AndAES_128",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha512.New384,
		KeyLen:    16,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA384ANDAES_256": {
		Name:      "PBEWithHMACSHA384AndAES_256",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha512.New384,
		KeyLen:    32,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA512ANDAES_128": {
		Name:      "PBEWithHMACSHA512AndAES_128",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha512.New,
		KeyLen:    16,
		IvLen:     16,
		BlockSize: 16,
	},
	"PBEWITHHMACSHA512ANDAES_256": {
		Name:      "PBEWithHMACSHA512AndAES_256",
		KeyDerive: PBKDF2HMAC,
		HashFunc:  sha512.New,
		KeyLen:    32,
		IvLen:     16,
		BlockSize: 16,
	},
}

// GetPBEAlgorithm returns the PBE algorithm definition by name (case-insensitive).
func GetPBEAlgorithm(name string) (*PBEAlgorithm, error) {
	upper := toUpperASCII(name)
	if alg, ok := algorithms[upper]; ok {
		return alg, nil
	}
	return nil, fmt.Errorf("unsupported PBE algorithm: %s", name)
}

// ListPBEAlgorithms returns all supported PBE algorithm names.
func ListPBEAlgorithms() []string {
	names := make([]string, 0, len(algorithms))
	for _, alg := range algorithms {
		names = append(names, alg.Name)
	}
	return names
}

// DigestAlgorithms lists all supported digest algorithm names.
var DigestAlgorithms = []string{
	"MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
}

func toUpperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}
