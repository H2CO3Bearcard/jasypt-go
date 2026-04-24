package jasypt

import (
	"fmt"
	"testing"
)

// TestPBEWithMD5AndTripleDES_Interop tests PBEWithMD5AndTripleDES Java interop.
func TestPBEWithMD5AndTripleDES_Interop(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithMD5AndTripleDES"

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
	}

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	for _, input := range inputs {
		t.Run(fmt.Sprintf("RoundTrip_%s", input), func(t *testing.T) {
			encrypted, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if decrypted != input {
				t.Fatalf("got %q, want %q", decrypted, input)
			}
		})

		t.Run(fmt.Sprintf("JavaToGo_%s", input), func(t *testing.T) {
			javaCiphertext := javaEncrypt(t, input, password, algorithm)
			goDecrypted, err := enc.Decrypt(javaCiphertext)
			if err != nil {
				t.Fatalf("Go decrypt failed: %v", err)
			}
			if goDecrypted != input {
				t.Fatalf("got %q, want %q", goDecrypted, input)
			}
		})

		t.Run(fmt.Sprintf("GoToJava_%s", input), func(t *testing.T) {
			goCiphertext, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Go encrypt failed: %v", err)
			}
			javaDecrypted := javaDecrypt(t, goCiphertext, password, algorithm)
			if javaDecrypted != input {
				t.Fatalf("got %q, want %q", javaDecrypted, input)
			}
		})
	}
}

// TestPBEWithSHA1AndDESede_Interop tests PBEWithSHA1AndDESede Java interop.
func TestPBEWithSHA1AndDESede_Interop(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithSHA1AndDESede"

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
	}

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	for _, input := range inputs {
		t.Run(fmt.Sprintf("RoundTrip_%s", input), func(t *testing.T) {
			encrypted, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if decrypted != input {
				t.Fatalf("got %q, want %q", decrypted, input)
			}
		})

		t.Run(fmt.Sprintf("JavaToGo_%s", input), func(t *testing.T) {
			javaCiphertext := javaEncrypt(t, input, password, algorithm)
			goDecrypted, err := enc.Decrypt(javaCiphertext)
			if err != nil {
				t.Fatalf("Go decrypt failed: %v", err)
			}
			if goDecrypted != input {
				t.Fatalf("got %q, want %q", goDecrypted, input)
			}
		})

		t.Run(fmt.Sprintf("GoToJava_%s", input), func(t *testing.T) {
			goCiphertext, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Go encrypt failed: %v", err)
			}
			javaDecrypted := javaDecrypt(t, goCiphertext, password, algorithm)
			if javaDecrypted != input {
				t.Fatalf("got %q, want %q", javaDecrypted, input)
			}
		})
	}
}

// TestPBEWithSHA1AndRC2_40_Interop tests PBEWithSHA1AndRC2_40 Java interop.
func TestPBEWithSHA1AndRC2_40_Interop(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithSHA1AndRC2_40"

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
	}

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	for _, input := range inputs {
		t.Run(fmt.Sprintf("RoundTrip_%s", input), func(t *testing.T) {
			encrypted, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if decrypted != input {
				t.Fatalf("got %q, want %q", decrypted, input)
			}
		})

		t.Run(fmt.Sprintf("JavaToGo_%s", input), func(t *testing.T) {
			javaCiphertext := javaEncrypt(t, input, password, algorithm)
			goDecrypted, err := enc.Decrypt(javaCiphertext)
			if err != nil {
				t.Fatalf("Go decrypt failed: %v", err)
			}
			if goDecrypted != input {
				t.Fatalf("got %q, want %q", goDecrypted, input)
			}
		})

		t.Run(fmt.Sprintf("GoToJava_%s", input), func(t *testing.T) {
			goCiphertext, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Go encrypt failed: %v", err)
			}
			javaDecrypted := javaDecrypt(t, goCiphertext, password, algorithm)
			if javaDecrypted != input {
				t.Fatalf("got %q, want %q", javaDecrypted, input)
			}
		})
	}
}

// TestPBEWithHMACSHA512AndAES_256_Interop tests the AES-256 algorithm with RandomIvGenerator.
func TestPBEWithHMACSHA512AndAES_256_Interop(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithHMACSHA512AndAES_256"

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
	}

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)
	enc.SetIvGenerator(&RandomIvGenerator{})

	for _, input := range inputs {
		t.Run(fmt.Sprintf("RoundTrip_%s", input), func(t *testing.T) {
			encrypted, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if decrypted != input {
				t.Fatalf("got %q, want %q", decrypted, input)
			}
		})

		t.Run(fmt.Sprintf("JavaToGo_%s", input), func(t *testing.T) {
			javaCiphertext := javaEncryptWithIv(t, input, password, algorithm)
			goDecrypted, err := enc.Decrypt(javaCiphertext)
			if err != nil {
				t.Fatalf("Go decrypt failed: %v", err)
			}
			if goDecrypted != input {
				t.Fatalf("got %q, want %q", goDecrypted, input)
			}
		})

		t.Run(fmt.Sprintf("GoToJava_%s", input), func(t *testing.T) {
			goCiphertext, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Go encrypt failed: %v", err)
			}
			javaDecrypted := javaDecryptWithIv(t, goCiphertext, password, algorithm)
			if javaDecrypted != input {
				t.Fatalf("got %q, want %q", javaDecrypted, input)
			}
		})
	}
}

// TestAllHMACAlgorithms_Interop tests all PBEWithHMAC*AndAES_* algorithms.
func TestAllHMACAlgorithms_Interop(t *testing.T) {
	algorithms := []string{
		"PBEWithHMACSHA1AndAES_128",
		"PBEWithHMACSHA1AndAES_256",
		"PBEWithHMACSHA224AndAES_128",
		"PBEWithHMACSHA224AndAES_256",
		"PBEWithHMACSHA256AndAES_128",
		"PBEWithHMACSHA256AndAES_256",
		"PBEWithHMACSHA384AndAES_128",
		"PBEWithHMACSHA384AndAES_256",
		"PBEWithHMACSHA512AndAES_128",
		"PBEWithHMACSHA512AndAES_256",
	}

	password := "testkey123"
	input := "Hello World"

	for _, algorithm := range algorithms {
		t.Run(algorithm, func(t *testing.T) {
			enc := NewStandardPBEStringEncryptor()
			enc.SetPassword(password)
			enc.SetAlgorithm(algorithm)
			enc.SetIvGenerator(&RandomIvGenerator{})

			// Round-trip
			encrypted, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if decrypted != input {
				t.Fatalf("Round-trip failed: got %q, want %q", decrypted, input)
			}

			// Java -> Go
			javaCiphertext := javaEncryptWithIv(t, input, password, algorithm)
			goDecrypted, err := enc.Decrypt(javaCiphertext)
			if err != nil {
				t.Fatalf("Java->Go decrypt failed: %v", err)
			}
			if goDecrypted != input {
				t.Fatalf("Java->Go: got %q, want %q", goDecrypted, input)
			}

			// Go -> Java
			goCiphertext, err := enc.Encrypt(input)
			if err != nil {
				t.Fatalf("Go encrypt failed: %v", err)
			}
			javaDecrypted := javaDecryptWithIv(t, goCiphertext, password, algorithm)
			if javaDecrypted != input {
				t.Fatalf("Go->Java: got %q, want %q", javaDecrypted, input)
			}
		})
	}
}

// TestPBEWithSHA1AndRC2_128_Interop tests PBEWithSHA1AndRC2_128 Java interop.
func TestPBEWithSHA1AndRC2_128_Interop(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithSHA1AndRC2_128"
	input := "Hello World"

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	// Round-trip
	encrypted, err := enc.Encrypt(input)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	decrypted, err := enc.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if decrypted != input {
		t.Fatalf("Round-trip failed: got %q, want %q", decrypted, input)
	}

	// Java -> Go
	javaCiphertext := javaEncrypt(t, input, password, algorithm)
	goDecrypted, err := enc.Decrypt(javaCiphertext)
	if err != nil {
		t.Fatalf("Java->Go decrypt failed: %v", err)
	}
	if goDecrypted != input {
		t.Fatalf("Java->Go: got %q, want %q", goDecrypted, input)
	}

	// Go -> Java
	goCiphertext, err := enc.Encrypt(input)
	if err != nil {
		t.Fatalf("Go encrypt failed: %v", err)
	}
	javaDecrypted := javaDecrypt(t, goCiphertext, password, algorithm)
	if javaDecrypted != input {
		t.Fatalf("Go->Java: got %q, want %q", javaDecrypted, input)
	}
}

// TestConvenienceEncryptors tests BasicTextEncryptor, StrongTextEncryptor, AES256TextEncryptor.
func TestConvenienceEncryptors(t *testing.T) {
	password := "testkey123"
	input := "Hello World"

	t.Run("BasicTextEncryptor", func(t *testing.T) {
		enc := NewBasicTextEncryptor()
		enc.SetPassword(password)
		encrypted, err := enc.Encrypt(input)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		decrypted, err := enc.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if decrypted != input {
			t.Fatalf("got %q, want %q", decrypted, input)
		}
		// Java interop
		javaDecrypted := javaDecrypt(t, encrypted, password, "PBEWithMD5AndDES")
		if javaDecrypted != input {
			t.Fatalf("Go->Java: got %q, want %q", javaDecrypted, input)
		}
	})

	t.Run("StrongTextEncryptor", func(t *testing.T) {
		enc := NewStrongTextEncryptor()
		enc.SetPassword(password)
		encrypted, err := enc.Encrypt(input)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		decrypted, err := enc.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if decrypted != input {
			t.Fatalf("got %q, want %q", decrypted, input)
		}
		javaDecrypted := javaDecrypt(t, encrypted, password, "PBEWithMD5AndTripleDES")
		if javaDecrypted != input {
			t.Fatalf("Go->Java: got %q, want %q", javaDecrypted, input)
		}
	})

	t.Run("AES256TextEncryptor", func(t *testing.T) {
		enc := NewAES256TextEncryptor()
		enc.SetPassword(password)
		encrypted, err := enc.Encrypt(input)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		decrypted, err := enc.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if decrypted != input {
			t.Fatalf("got %q, want %q", decrypted, input)
		}
		javaDecrypted := javaDecryptWithIv(t, encrypted, password, "PBEWithHMACSHA512AndAES_256")
		if javaDecrypted != input {
			t.Fatalf("Go->Java: got %q, want %q", javaDecrypted, input)
		}
	})
}

// TestPasswordEncryptors tests BasicPasswordEncryptor and StrongPasswordEncryptor.
func TestPasswordEncryptors(t *testing.T) {
	t.Run("BasicPasswordEncryptor", func(t *testing.T) {
		enc := NewBasicPasswordEncryptor()
		password := "mySecretPassword"

		encrypted, err := enc.EncryptPassword(password)
		if err != nil {
			t.Fatalf("EncryptPassword failed: %v", err)
		}

		matches, err := enc.CheckPassword(password, encrypted)
		if err != nil {
			t.Fatalf("CheckPassword failed: %v", err)
		}
		if !matches {
			t.Fatal("Password should match")
		}

		matches, err = enc.CheckPassword("wrongPassword", encrypted)
		if err != nil {
			t.Fatalf("CheckPassword failed: %v", err)
		}
		if matches {
			t.Fatal("Wrong password should not match")
		}
	})

	t.Run("StrongPasswordEncryptor", func(t *testing.T) {
		enc := NewStrongPasswordEncryptor()
		password := "mySecretPassword"

		encrypted, err := enc.EncryptPassword(password)
		if err != nil {
			t.Fatalf("EncryptPassword failed: %v", err)
		}

		matches, err := enc.CheckPassword(password, encrypted)
		if err != nil {
			t.Fatalf("CheckPassword failed: %v", err)
		}
		if !matches {
			t.Fatal("Password should match")
		}

		matches, err = enc.CheckPassword("wrongPassword", encrypted)
		if err != nil {
			t.Fatalf("CheckPassword failed: %v", err)
		}
		if matches {
			t.Fatal("Wrong password should not match")
		}
	})
}

// javaEncryptWithIv uses Java jasypt CLI with ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator
func javaEncryptWithIv(t *testing.T, input, password, algorithm string) string {
	t.Helper()
	return javaEncryptFull(t, input, password, algorithm, "org.jasypt.iv.RandomIvGenerator")
}

func javaDecryptWithIv(t *testing.T, input, password, algorithm string) string {
	t.Helper()
	return javaDecryptFull(t, input, password, algorithm, "org.jasypt.iv.RandomIvGenerator")
}
