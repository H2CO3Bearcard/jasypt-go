package generator

import (
	"crypto/rand"
)

// SaltGenerator defines the interface for generating salt bytes.
type SaltGenerator interface {
	GenerateSalt(lengthBytes int) ([]byte, error)
	IncludePlainSaltInEncryptionResults() bool
}

// RandomSaltGenerator generates random salt using crypto/rand.
type RandomSaltGenerator struct{}

func (r *RandomSaltGenerator) GenerateSalt(lengthBytes int) ([]byte, error) {
	salt := make([]byte, lengthBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func (r *RandomSaltGenerator) IncludePlainSaltInEncryptionResults() bool {
	return true
}

// FixedByteArraySaltGenerator always returns the same salt bytes.
type FixedByteArraySaltGenerator struct {
	salt []byte
}

func NewFixedByteArraySaltGenerator(salt []byte) *FixedByteArraySaltGenerator {
	s := make([]byte, len(salt))
	copy(s, salt)
	return &FixedByteArraySaltGenerator{salt: s}
}

func (f *FixedByteArraySaltGenerator) GenerateSalt(lengthBytes int) ([]byte, error) {
	if lengthBytes > len(f.salt) {
		result := make([]byte, lengthBytes)
		copy(result, f.salt)
		return result, nil
	}
	result := make([]byte, lengthBytes)
	copy(result, f.salt[:lengthBytes])
	return result, nil
}

func (f *FixedByteArraySaltGenerator) IncludePlainSaltInEncryptionResults() bool {
	return false
}

// ZeroSaltGenerator always returns all-zero salt.
type ZeroSaltGenerator struct{}

func (z *ZeroSaltGenerator) GenerateSalt(lengthBytes int) ([]byte, error) {
	return make([]byte, lengthBytes), nil
}

func (z *ZeroSaltGenerator) IncludePlainSaltInEncryptionResults() bool {
	return false
}
