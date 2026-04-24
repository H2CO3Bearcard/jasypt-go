package jasypt

import "jasypt-go/pkg/jasypt/generator"

type IvGenerator = generator.IvGenerator
type NoIvGenerator = generator.NoIvGenerator
type RandomIvGenerator = generator.RandomIvGenerator
type FixedIvGenerator = generator.FixedIvGenerator

func NewFixedIvGenerator(iv []byte) *FixedIvGenerator {
	return generator.NewFixedIvGenerator(iv)
}
