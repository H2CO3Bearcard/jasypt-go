package jasypt

import "jasypt-go/pkg/jasypt/codec"

func appendArrays(a, b []byte) []byte {
	return codec.AppendArrays(a, b)
}

func constantTimeEqual(a, b []byte) bool {
	return codec.ConstantTimeEqual(a, b)
}
