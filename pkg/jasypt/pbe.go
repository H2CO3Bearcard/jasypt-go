package jasypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"fmt"
	"hash"

	"golang.org/x/crypto/pbkdf2"
)

// pbkdf1 implements PKCS#5 v1.5 key derivation.
// DK = H^c(password || salt) where c = iterations
// The derived key material is split: first keyLen bytes = key, next ivLen bytes = IV.
func pbkdf1(hashFunc func() hash.Hash, password, salt []byte, iterations, keyLen, ivLen int) (key, iv []byte) {
	h := hashFunc()
	h.Write(password)
	h.Write(salt)
	dk := h.Sum(nil)

	for i := 1; i < iterations; i++ {
		h.Reset()
		h.Write(dk)
		dk = h.Sum(nil)
	}

	key = make([]byte, keyLen)
	iv = make([]byte, ivLen)
	copy(key, dk[:keyLen])
	copy(iv, dk[keyLen:keyLen+ivLen])
	return
}

// pbkdf1DESede implements the proprietary SunJCE key derivation for PBEWithMD5AndTripleDES.
// This is NOT standard PBKDF1. It splits the salt into two halves and runs
// two independent derivation rounds, concatenating password in each iteration.
// See OpenJDK PBES1Core.deriveCipherKey() for the DESede case.
func pbkdf1DESede(password, salt []byte, iterations int) (key, iv []byte) {
	// If the two salt halves are identical, invert the first half
	saltCopy := make([]byte, len(salt))
	copy(saltCopy, salt)

	same := true
	for i := 0; i < 4; i++ {
		if saltCopy[i] != saltCopy[i+4] {
			same = false
			break
		}
	}
	if same {
		// Invert first half
		saltCopy[0], saltCopy[3] = saltCopy[3], saltCopy[0]
		saltCopy[1], saltCopy[2] = saltCopy[2], saltCopy[1]
	}

	// Derive 32 bytes: 16 from each salt half
	result := make([]byte, 32) // DESedeKeySpec.DES_EDE_KEY_LEN(24) + DES_BLOCK_SIZE(8)

	h := md5.New()
	for i := 0; i < 2; i++ {
		// First iteration: MD5(salt_half || password)
		h.Reset()
		h.Write(saltCopy[i*4 : i*4+4])
		h.Write(password)
		toBeHashed := h.Sum(nil)

		// Remaining iterations: MD5(toBeHashed || password)
		for j := 1; j < iterations; j++ {
			h.Reset()
			h.Write(toBeHashed)
			h.Write(password)
			toBeHashed = h.Sum(toBeHashed[:0])
		}

		copy(result[i*16:], toBeHashed)
	}

	// Key = first 24 bytes, IV = last 8 bytes
	key = make([]byte, 24)
	iv = make([]byte, 8)
	copy(key, result[:24])
	copy(iv, result[24:32])
	return
}

// pkcs12DeriveKey implements PKCS#12 key derivation (RFC 7292, Appendix B).
// This is used by PBEWithSHA1AndDESede, PBEWithSHA1AndRC2_40, etc.
func pkcs12DeriveKey(hashFunc func() hash.Hash, purpose byte, password, salt []byte, iterations, keyLen int) []byte {
	h := hashFunc()
	blockSize := h.BlockSize()
	hashSize := h.Size()

	// Step 1: Construct D (diversifier)
	D := make([]byte, blockSize)
	for i := range D {
		D[i] = purpose
	}

	// Step 2: Concatenate salt to be a multiple of blockSize
	S := pkcs12PadOrTruncate(salt, blockSize)

	// Step 3: Encode password as BMPString (big-endian UTF-16) + null terminator
	// then pad to multiple of blockSize
	P := pkcs12PadOrTruncate(pkcs12BMPString(password), blockSize)

	// Step 4: I = S || P
	I := append(S, P...)

	// Step 5: Derive key material
	result := make([]byte, 0, keyLen)
	for len(result) < keyLen {
		// A = H^c(D || I)
		h.Reset()
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for j := 1; j < iterations; j++ {
			h.Reset()
			h.Write(A)
			A = h.Sum(nil)
		}
		result = append(result, A...)

		if len(result) >= keyLen {
			break
		}

		// Step 6: Concatenate A to fill blockSize, then increment I
		Aj := pkcs12PadOrTruncate(A, blockSize)
		for k := 0; k < len(I)/blockSize; k++ {
			pkcs12AddOne(I[k*blockSize:(k+1)*blockSize], Aj, hashSize)
		}
	}

	return result[:keyLen]
}

func pkcs12BMPString(password []byte) []byte {
	// Convert password bytes to BMP string (big-endian UTF-16) with null terminator
	bmp := make([]byte, (len(password)+1)*2)
	for i, b := range password {
		bmp[i*2] = 0
		bmp[i*2+1] = b
	}
	// Null terminator already zero from make
	return bmp
}

func pkcs12PadOrTruncate(data []byte, blockSize int) []byte {
	if len(data) == 0 {
		return make([]byte, 0)
	}
	// Pad data to be a multiple of blockSize by repeating
	padded := make([]byte, ((len(data)+blockSize-1)/blockSize)*blockSize)
	for i := range padded {
		padded[i] = data[i%len(data)]
	}
	return padded
}

func pkcs12AddOne(dest, b []byte, _ int) {
	// dest = dest + b + 1 (big-endian addition)
	carry := 1
	for j := len(dest) - 1; j >= 0; j-- {
		sum := int(dest[j]) + int(b[j%len(b)]) + carry
		dest[j] = byte(sum & 0xff)
		carry = sum >> 8
	}
}

// deriveKeyAndIV derives the cipher key and IV from password and salt
// using the appropriate key derivation function for the algorithm.
func deriveKeyAndIV(alg *PBEAlgorithm, password, salt []byte, iterations int) (key, iv []byte, err error) {
	switch alg.KeyDerive {
	case PBKDF1:
		algUpper := toUpperASCII(alg.Name)
		if algUpper == "PBEWITHMD5ANDTRIPLEDES" {
			// Special SunJCE proprietary key derivation
			key, iv = pbkdf1DESede(password, salt, iterations)
		} else {
			key, iv = pbkdf1(alg.HashFunc, password, salt, iterations, alg.KeyLen, alg.IvLen)
		}
		return key, iv, nil

	case PKCS12KDF:
		key = pkcs12DeriveKey(alg.HashFunc, 1, password, salt, iterations, alg.KeyLen)
		if alg.IvLen > 0 {
			iv = pkcs12DeriveKey(alg.HashFunc, 2, password, salt, iterations, alg.IvLen)
		} else {
			iv = []byte{}
		}
		return key, iv, nil

	case PBKDF2HMAC:
		// For PBKDF2-based algorithms (PBEWithHMACSHA*AndAES_*),
		// the key is derived using PBKDF2. The IV is NOT derived from PBKDF2;
		// it's provided separately (via RandomIvGenerator or NoIvGenerator).
		key = pbkdf2.Key(password, salt, iterations, alg.KeyLen, alg.HashFunc)
		// IV will be provided externally
		iv = nil
		return key, iv, nil

	default:
		return nil, nil, fmt.Errorf("unsupported key derivation type: %d", alg.KeyDerive)
	}
}

// newCipherEncrypter creates a cipher.BlockMode or cipher.Stream for encryption.
func newCipherEncrypter(alg *PBEAlgorithm, key, iv []byte) (interface{}, error) {
	algUpper := toUpperASCII(alg.Name)

	switch {
	case algUpper == "PBEWITHMD5ANDDES":
		block, err := des.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCEncrypter(block, iv), nil

	case algUpper == "PBEWITHMD5ANDTRIPLEDES" || algUpper == "PBEWITHSHA1ANDDESEDE":
		block, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCEncrypter(block, iv), nil

	case algUpper == "PBEWITHSHA1ANDRC2_40" || algUpper == "PBEWITHSHA1ANDRC2_128":
		block, err := newRC2Cipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCEncrypter(block, iv), nil

	case algUpper == "PBEWITHSHA1ANDRC4_40" || algUpper == "PBEWITHSHA1ANDRC4_128":
		return rc4.NewCipher(key)

	case contains(algUpper, "AES"):
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCEncrypter(block, iv), nil

	default:
		return nil, fmt.Errorf("unsupported cipher for algorithm: %s", alg.Name)
	}
}

// newCipherDecrypter creates a cipher.BlockMode or cipher.Stream for decryption.
func newCipherDecrypter(alg *PBEAlgorithm, key, iv []byte) (interface{}, error) {
	algUpper := toUpperASCII(alg.Name)

	switch {
	case algUpper == "PBEWITHMD5ANDDES":
		block, err := des.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCDecrypter(block, iv), nil

	case algUpper == "PBEWITHMD5ANDTRIPLEDES" || algUpper == "PBEWITHSHA1ANDDESEDE":
		block, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCDecrypter(block, iv), nil

	case algUpper == "PBEWITHSHA1ANDRC2_40" || algUpper == "PBEWITHSHA1ANDRC2_128":
		block, err := newRC2Cipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCDecrypter(block, iv), nil

	case algUpper == "PBEWITHSHA1ANDRC4_40" || algUpper == "PBEWITHSHA1ANDRC4_128":
		return rc4.NewCipher(key)

	case contains(algUpper, "AES"):
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCBCDecrypter(block, iv), nil

	default:
		return nil, fmt.Errorf("unsupported cipher for algorithm: %s", alg.Name)
	}
}

// encrypt performs the actual cipher encryption with PKCS5 padding.
func cipherEncrypt(enc interface{}, plaintext []byte) ([]byte, error) {
	switch e := enc.(type) {
	case cipher.BlockMode:
		padded := pkcs5Pad(plaintext, e.BlockSize())
		ciphertext := make([]byte, len(padded))
		e.CryptBlocks(ciphertext, padded)
		return ciphertext, nil
	case *rc4.Cipher:
		ciphertext := make([]byte, len(plaintext))
		e.XORKeyStream(ciphertext, plaintext)
		return ciphertext, nil
	default:
		return nil, fmt.Errorf("unsupported cipher type")
	}
}

// decrypt performs the actual cipher decryption with PKCS5 unpadding.
func cipherDecrypt(dec interface{}, ciphertext []byte) ([]byte, error) {
	switch d := dec.(type) {
	case cipher.BlockMode:
		if len(ciphertext)%d.BlockSize() != 0 {
			return nil, fmt.Errorf("ciphertext is not a multiple of block size")
		}
		plaintext := make([]byte, len(ciphertext))
		d.CryptBlocks(plaintext, ciphertext)
		return pkcs5Unpad(plaintext)
	case *rc4.Cipher:
		plaintext := make([]byte, len(ciphertext))
		d.XORKeyStream(plaintext, ciphertext)
		return plaintext, nil
	default:
		return nil, fmt.Errorf("unsupported cipher type")
	}
}

// pkcs5Pad adds PKCS#5/PKCS#7 padding.
func pkcs5Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := make([]byte, padding)
	for i := range padtext {
		padtext[i] = byte(padding)
	}
	return append(data, padtext...)
}

// pkcs5Unpad removes PKCS#5/PKCS#7 padding.
func pkcs5Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty data")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > len(data) {
		return nil, fmt.Errorf("invalid padding")
	}
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, fmt.Errorf("invalid padding")
		}
	}
	return data[:len(data)-padding], nil
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
