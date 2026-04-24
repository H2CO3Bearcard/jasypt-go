package generator

import (
	"crypto/rand"
)

// IvGenerator defines the interface for generating initialization vectors.
type IvGenerator interface {
	GenerateIv(lengthBytes int) ([]byte, error)
	IncludePlainIvInEncryptionResults() bool
}

// NoIvGenerator returns an empty IV. Default for backwards compatibility.
type NoIvGenerator struct{}

func (n *NoIvGenerator) GenerateIv(lengthBytes int) ([]byte, error) {
	return []byte{}, nil
}

func (n *NoIvGenerator) IncludePlainIvInEncryptionResults() bool {
	return false
}

// RandomIvGenerator generates random IV using crypto/rand.
type RandomIvGenerator struct{}

func (r *RandomIvGenerator) GenerateIv(lengthBytes int) ([]byte, error) {
	iv := make([]byte, lengthBytes)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return iv, nil
}

func (r *RandomIvGenerator) IncludePlainIvInEncryptionResults() bool {
	return true
}

// FixedIvGenerator always returns the same IV bytes.
type FixedIvGenerator struct {
	iv []byte
}

func NewFixedIvGenerator(iv []byte) *FixedIvGenerator {
	i := make([]byte, len(iv))
	copy(i, iv)
	return &FixedIvGenerator{iv: i}
}

func (f *FixedIvGenerator) GenerateIv(lengthBytes int) ([]byte, error) {
	if lengthBytes > len(f.iv) {
		result := make([]byte, lengthBytes)
		copy(result, f.iv)
		return result, nil
	}
	result := make([]byte, lengthBytes)
	copy(result, f.iv[:lengthBytes])
	return result, nil
}

func (f *FixedIvGenerator) IncludePlainIvInEncryptionResults() bool {
	return false
}
