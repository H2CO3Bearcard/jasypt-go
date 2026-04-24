package jasypt

import (
	"fmt"
	"sync"
)

const (
	defaultAlgorithm              = "PBEWithMD5AndDES"
	defaultKeyObtentionIterations = 1000
	defaultSaltSizeBytes          = 8
	defaultIvSizeBytes            = 16
)

// StandardPBEByteEncryptor performs byte-level PBE encryption/decryption.
// This is the Go equivalent of org.jasypt.encryption.pbe.StandardPBEByteEncryptor.
type StandardPBEByteEncryptor struct {
	mu            sync.Mutex
	algorithm     string
	password      string
	iterations    int
	saltGenerator SaltGenerator
	ivGenerator   IvGenerator
	alg           *PBEAlgorithm
	saltSizeBytes int
	ivSizeBytes   int
	initialized   bool
}

// NewStandardPBEByteEncryptor creates a new encryptor with default settings.
func NewStandardPBEByteEncryptor() *StandardPBEByteEncryptor {
	return &StandardPBEByteEncryptor{
		algorithm:     defaultAlgorithm,
		iterations:    defaultKeyObtentionIterations,
		saltGenerator: &RandomSaltGenerator{},
		ivGenerator:   &NoIvGenerator{},
	}
}

func (e *StandardPBEByteEncryptor) SetAlgorithm(algorithm string) {
	e.algorithm = algorithm
}

func (e *StandardPBEByteEncryptor) SetPassword(password string) {
	e.password = password
}

func (e *StandardPBEByteEncryptor) SetKeyObtentionIterations(iterations int) {
	e.iterations = iterations
}

func (e *StandardPBEByteEncryptor) SetSaltGenerator(sg SaltGenerator) {
	e.saltGenerator = sg
}

func (e *StandardPBEByteEncryptor) SetIvGenerator(ig IvGenerator) {
	e.ivGenerator = ig
}

func (e *StandardPBEByteEncryptor) initialize() error {
	if e.initialized {
		return nil
	}

	if e.password == "" {
		return fmt.Errorf("password not set for Password Based Encryptor")
	}

	alg, err := GetPBEAlgorithm(e.algorithm)
	if err != nil {
		return err
	}
	e.alg = alg

	// Salt and IV sizes are set to the algorithm's block size (if > 0)
	// This matches Java's behavior: this.saltSizeBytes = algorithmBlockSize
	if alg.BlockSize > 0 {
		e.saltSizeBytes = alg.BlockSize
		e.ivSizeBytes = alg.BlockSize
	} else {
		e.saltSizeBytes = defaultSaltSizeBytes
		e.ivSizeBytes = defaultIvSizeBytes
	}

	e.initialized = true
	return nil
}

// Encrypt encrypts a byte array message.
// Output format: [salt | iv | ciphertext] (salt and iv only if their generators include them)
func (e *StandardPBEByteEncryptor) Encrypt(message []byte) ([]byte, error) {
	if message == nil {
		return nil, nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.initialize(); err != nil {
		return nil, err
	}

	// Normalize password to NFC
	normalizedPassword := normalizeToNFC(e.password)

	// Generate salt
	salt, err := e.saltGenerator.GenerateSalt(e.saltSizeBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	// Generate IV from IvGenerator
	ivFromGenerator, err := e.ivGenerator.GenerateIv(e.ivSizeBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to generate IV: %w", err)
	}

	// Derive key and IV from password + salt
	key, derivedIV, err := deriveKeyAndIV(e.alg, []byte(normalizedPassword), salt, e.iterations)
	if err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}

	// Determine the actual IV to use for encryption
	var encryptionIV []byte
	if e.alg.KeyDerive == PBKDF2HMAC {
		// For PBKDF2-based algorithms, the IV comes from the IvGenerator
		// (RandomIvGenerator provides it, NoIvGenerator returns empty)
		encryptionIV = ivFromGenerator
		if len(encryptionIV) == 0 && e.alg.IvLen > 0 {
			// If NoIvGenerator is used with an AES algorithm, we need an IV
			// In Java, this would be passed via PBEParameterSpec
			// For PBKDF2, the IV must come from the generator
			encryptionIV = make([]byte, e.alg.IvLen)
		}
	} else {
		// For PBKDF1 and PKCS12KDF, the IV is derived from the key derivation
		encryptionIV = derivedIV
	}

	// Create cipher and encrypt
	enc, err := newCipherEncrypter(e.alg, key, encryptionIV)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	encryptedMessage, err := cipherEncrypt(enc, message)
	if err != nil {
		return nil, fmt.Errorf("encryption failed: %w", err)
	}

	// Build output: prepend IV (if included), then prepend salt (if included)
	// Java order: first prepend IV, then prepend salt
	// Result: [salt | iv | ciphertext]
	if e.ivGenerator.IncludePlainIvInEncryptionResults() {
		encryptedMessage = appendArrays(ivFromGenerator, encryptedMessage)
	}

	if e.saltGenerator.IncludePlainSaltInEncryptionResults() {
		encryptedMessage = appendArrays(salt, encryptedMessage)
	}

	return encryptedMessage, nil
}

// Decrypt decrypts a byte array message.
func (e *StandardPBEByteEncryptor) Decrypt(encryptedMessage []byte) ([]byte, error) {
	if encryptedMessage == nil {
		return nil, nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.initialize(); err != nil {
		return nil, err
	}

	normalizedPassword := normalizeToNFC(e.password)

	// Extract salt from the beginning if included
	var salt []byte
	var encryptedMessageKernel []byte

	if e.saltGenerator.IncludePlainSaltInEncryptionResults() {
		if len(encryptedMessage) <= e.saltSizeBytes {
			return nil, fmt.Errorf("encrypted message too short")
		}
		salt = encryptedMessage[:e.saltSizeBytes]
		encryptedMessageKernel = encryptedMessage[e.saltSizeBytes:]
	} else {
		var err error
		salt, err = e.saltGenerator.GenerateSalt(e.saltSizeBytes)
		if err != nil {
			return nil, err
		}
		encryptedMessageKernel = encryptedMessage
	}

	// Extract IV if included
	var ivFromMessage []byte
	if e.ivGenerator.IncludePlainIvInEncryptionResults() {
		if len(encryptedMessageKernel) <= e.ivSizeBytes {
			return nil, fmt.Errorf("encrypted message too short for IV extraction")
		}
		ivFromMessage = encryptedMessageKernel[:e.ivSizeBytes]
		encryptedMessageKernel = encryptedMessageKernel[e.ivSizeBytes:]
	}

	// Derive key and IV from password + salt
	key, derivedIV, err := deriveKeyAndIV(e.alg, []byte(normalizedPassword), salt, e.iterations)
	if err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}

	// Determine the actual IV to use for decryption
	var decryptionIV []byte
	if e.alg.KeyDerive == PBKDF2HMAC {
		if ivFromMessage != nil {
			decryptionIV = ivFromMessage
		} else {
			ivFromGenerator, err := e.ivGenerator.GenerateIv(e.ivSizeBytes)
			if err != nil {
				return nil, err
			}
			decryptionIV = ivFromGenerator
			if len(decryptionIV) == 0 && e.alg.IvLen > 0 {
				decryptionIV = make([]byte, e.alg.IvLen)
			}
		}
	} else {
		decryptionIV = derivedIV
	}

	// Create cipher and decrypt
	dec, err := newCipherDecrypter(e.alg, key, decryptionIV)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	plaintext, err := cipherDecrypt(dec, encryptedMessageKernel)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

// StandardPBEStringEncryptor performs string-level PBE encryption/decryption.
// This is the Go equivalent of org.jasypt.encryption.pbe.StandardPBEStringEncryptor.
type StandardPBEStringEncryptor struct {
	byteEncryptor          *StandardPBEByteEncryptor
	stringOutputTypeBase64 bool
}

// NewStandardPBEStringEncryptor creates a new string encryptor with default settings.
func NewStandardPBEStringEncryptor() *StandardPBEStringEncryptor {
	return &StandardPBEStringEncryptor{
		byteEncryptor:          NewStandardPBEByteEncryptor(),
		stringOutputTypeBase64: true,
	}
}

func (e *StandardPBEStringEncryptor) SetAlgorithm(algorithm string) {
	e.byteEncryptor.SetAlgorithm(algorithm)
}

func (e *StandardPBEStringEncryptor) SetPassword(password string) {
	e.byteEncryptor.SetPassword(password)
}

func (e *StandardPBEStringEncryptor) SetKeyObtentionIterations(iterations int) {
	e.byteEncryptor.SetKeyObtentionIterations(iterations)
}

func (e *StandardPBEStringEncryptor) SetSaltGenerator(sg SaltGenerator) {
	e.byteEncryptor.SetSaltGenerator(sg)
}

func (e *StandardPBEStringEncryptor) SetIvGenerator(ig IvGenerator) {
	e.byteEncryptor.SetIvGenerator(ig)
}

// SetStringOutputType sets the output encoding type: "base64" or "hexadecimal".
func (e *StandardPBEStringEncryptor) SetStringOutputType(outputType string) {
	e.stringOutputTypeBase64 = toUpperASCII(outputType) != "HEXADECIMAL"
}

// Encrypt encrypts a string message and returns the encoded result.
func (e *StandardPBEStringEncryptor) Encrypt(message string) (string, error) {
	if message == "" {
		return "", nil
	}

	messageBytes := []byte(message)
	encryptedBytes, err := e.byteEncryptor.Encrypt(messageBytes)
	if err != nil {
		return "", err
	}

	if e.stringOutputTypeBase64 {
		encoded := encodeBase64(encryptedBytes)
		return string(encoded), nil
	}
	return toHexadecimal(encryptedBytes), nil
}

// Decrypt decrypts an encoded string message.
func (e *StandardPBEStringEncryptor) Decrypt(encryptedMessage string) (string, error) {
	if encryptedMessage == "" {
		return "", nil
	}

	var encryptedBytes []byte
	var err error

	if e.stringOutputTypeBase64 {
		encryptedBytes, err = decodeBase64([]byte(encryptedMessage))
		if err != nil {
			return "", fmt.Errorf("failed to decode base64: %w", err)
		}
	} else {
		encryptedBytes, err = fromHexadecimal(encryptedMessage)
		if err != nil {
			return "", fmt.Errorf("failed to decode hex: %w", err)
		}
	}

	decryptedBytes, err := e.byteEncryptor.Decrypt(encryptedBytes)
	if err != nil {
		return "", err
	}

	return string(decryptedBytes), nil
}
