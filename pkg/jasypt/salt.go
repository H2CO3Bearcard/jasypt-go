package jasypt

import "jasypt-go/pkg/jasypt/generator"

type SaltGenerator = generator.SaltGenerator
type RandomSaltGenerator = generator.RandomSaltGenerator
type FixedByteArraySaltGenerator = generator.FixedByteArraySaltGenerator
type ZeroSaltGenerator = generator.ZeroSaltGenerator

func NewFixedByteArraySaltGenerator(salt []byte) *FixedByteArraySaltGenerator {
	return generator.NewFixedByteArraySaltGenerator(salt)
}
