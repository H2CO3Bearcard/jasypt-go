// Package jasypt provides a Go implementation of the Java jasypt encryption library,
// fully compatible with Java jasypt 1.9.3 for cross-platform encryption/decryption.
package jasypt

// BasicTextEncryptor uses PBEWithMD5AndDES (default jasypt algorithm).
type BasicTextEncryptor struct {
	enc *StandardPBEStringEncryptor
}

func NewBasicTextEncryptor() *BasicTextEncryptor {
	e := NewStandardPBEStringEncryptor()
	e.SetAlgorithm("PBEWithMD5AndDES")
	return &BasicTextEncryptor{enc: e}
}

func (b *BasicTextEncryptor) SetPassword(password string) {
	b.enc.SetPassword(password)
}

func (b *BasicTextEncryptor) Encrypt(message string) (string, error) {
	return b.enc.Encrypt(message)
}

func (b *BasicTextEncryptor) Decrypt(encryptedMessage string) (string, error) {
	return b.enc.Decrypt(encryptedMessage)
}

// StrongTextEncryptor uses PBEWithMD5AndTripleDES.
type StrongTextEncryptor struct {
	enc *StandardPBEStringEncryptor
}

func NewStrongTextEncryptor() *StrongTextEncryptor {
	e := NewStandardPBEStringEncryptor()
	e.SetAlgorithm("PBEWithMD5AndTripleDES")
	return &StrongTextEncryptor{enc: e}
}

func (s *StrongTextEncryptor) SetPassword(password string) {
	s.enc.SetPassword(password)
}

func (s *StrongTextEncryptor) Encrypt(message string) (string, error) {
	return s.enc.Encrypt(message)
}

func (s *StrongTextEncryptor) Decrypt(encryptedMessage string) (string, error) {
	return s.enc.Decrypt(encryptedMessage)
}

// AES256TextEncryptor uses PBEWithHMACSHA512AndAES_256 with RandomIvGenerator.
type AES256TextEncryptor struct {
	enc *StandardPBEStringEncryptor
}

func NewAES256TextEncryptor() *AES256TextEncryptor {
	e := NewStandardPBEStringEncryptor()
	e.SetAlgorithm("PBEWithHMACSHA512AndAES_256")
	e.SetIvGenerator(&RandomIvGenerator{})
	return &AES256TextEncryptor{enc: e}
}

func (a *AES256TextEncryptor) SetPassword(password string) {
	a.enc.SetPassword(password)
}

func (a *AES256TextEncryptor) Encrypt(message string) (string, error) {
	return a.enc.Encrypt(message)
}

func (a *AES256TextEncryptor) Decrypt(encryptedMessage string) (string, error) {
	return a.enc.Decrypt(encryptedMessage)
}

// BasicPasswordEncryptor uses MD5 digest with salt=8, iterations=1000.
type BasicPasswordEncryptor struct {
	digester *StandardStringDigester
}

func NewBasicPasswordEncryptor() *BasicPasswordEncryptor {
	d := NewStandardStringDigester()
	d.SetAlgorithm("MD5")
	d.SetSaltSizeBytes(8)
	d.SetIterations(1000)
	return &BasicPasswordEncryptor{digester: d}
}

func (b *BasicPasswordEncryptor) EncryptPassword(password string) (string, error) {
	return b.digester.Digest(password)
}

func (b *BasicPasswordEncryptor) CheckPassword(plainPassword, encryptedPassword string) (bool, error) {
	return b.digester.Matches(plainPassword, encryptedPassword)
}

// StrongPasswordEncryptor uses SHA-256 digest with salt=16, iterations=100000.
type StrongPasswordEncryptor struct {
	digester *StandardStringDigester
}

func NewStrongPasswordEncryptor() *StrongPasswordEncryptor {
	d := NewStandardStringDigester()
	d.SetAlgorithm("SHA-256")
	d.SetSaltSizeBytes(16)
	d.SetIterations(100000)
	return &StrongPasswordEncryptor{digester: d}
}

func (s *StrongPasswordEncryptor) EncryptPassword(password string) (string, error) {
	return s.digester.Digest(password)
}

func (s *StrongPasswordEncryptor) CheckPassword(plainPassword, encryptedPassword string) (bool, error) {
	return s.digester.Matches(plainPassword, encryptedPassword)
}
