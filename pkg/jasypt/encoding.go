package jasypt

import "jasypt-go/pkg/jasypt/codec"

const (
	StringOutputTypeBase64      = codec.StringOutputTypeBase64
	StringOutputTypeHexadecimal = codec.StringOutputTypeHexadecimal
)

func encodeBase64(data []byte) []byte {
	return codec.EncodeBase64(data)
}

func decodeBase64(data []byte) ([]byte, error) {
	return codec.DecodeBase64(data)
}

func toHexadecimal(data []byte) string {
	return codec.ToHexadecimal(data)
}

func fromHexadecimal(s string) ([]byte, error) {
	return codec.FromHexadecimal(s)
}
