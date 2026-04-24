package jasypt

import (
	"golang.org/x/text/unicode/norm"
)

// normalizeToNFC normalizes a string to Unicode NFC form.
// This matches Java's java.text.Normalizer.normalize(str, Normalizer.Form.NFC).
func normalizeToNFC(s string) string {
	return norm.NFC.String(s)
}
