package codec

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

const (
	StringOutputTypeBase64      = "base64"
	StringOutputTypeHexadecimal = "hexadecimal"
)

func EncodeBase64(data []byte) []byte {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(data)))
	base64.StdEncoding.Encode(encoded, data)
	return encoded
}

func DecodeBase64(data []byte) ([]byte, error) {
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Decode(decoded, data)
	if err != nil {
		return nil, err
	}
	return decoded[:n], nil
}

func ToHexadecimal(data []byte) string {
	return strings.ToUpper(hex.EncodeToString(data))
}

func FromHexadecimal(s string) ([]byte, error) {
	return hex.DecodeString(s)
}

func AppendArrays(a, b []byte) []byte {
	result := make([]byte, len(a)+len(b))
	copy(result, a)
	copy(result[len(a):], b)
	return result
}

func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
