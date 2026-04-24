package jasypt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func projectRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd failed: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("project root not found from %q: %v", wd, err)
	}
	return root
}

func javaJarPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(projectRoot(t), "jasypt-1.9.3", "lib", "jasypt-1.9.3.jar")
}

// javaEncrypt uses the Java jasypt CLI to encrypt a string.
func javaEncrypt(t *testing.T, input, password, algorithm string) string {
	t.Helper()
	cmd := exec.Command("java", "-classpath", javaJarPath(t),
		"org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI",
		fmt.Sprintf("input=%s", input),
		fmt.Sprintf("password=%s", password),
		fmt.Sprintf("algorithm=%s", algorithm))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Java encrypt failed: %v\n%s", err, out)
	}
	// Parse output - last non-empty line
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	result := strings.TrimSpace(lines[len(lines)-1])
	return result
}

// javaDecrypt uses the Java jasypt CLI to decrypt a string.
func javaDecrypt(t *testing.T, input, password, algorithm string) string {
	t.Helper()
	cmd := exec.Command("java", "-classpath", javaJarPath(t),
		"org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI",
		fmt.Sprintf("input=%s", input),
		fmt.Sprintf("password=%s", password),
		fmt.Sprintf("algorithm=%s", algorithm))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Java decrypt failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	result := strings.TrimSpace(lines[len(lines)-1])
	return result
}

// javaEncryptFull uses the Java jasypt CLI with optional ivGeneratorClassName.
func javaEncryptFull(t *testing.T, input, password, algorithm, ivGenerator string) string {
	t.Helper()
	args := []string{"-classpath", javaJarPath(t),
		"org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI",
		fmt.Sprintf("input=%s", input),
		fmt.Sprintf("password=%s", password),
		fmt.Sprintf("algorithm=%s", algorithm)}
	if ivGenerator != "" {
		args = append(args, fmt.Sprintf("ivGeneratorClassName=%s", ivGenerator))
	}
	cmd := exec.Command("java", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Java encrypt failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	result := strings.TrimSpace(lines[len(lines)-1])
	return result
}

// javaDecryptFull uses the Java jasypt CLI with optional ivGeneratorClassName.
func javaDecryptFull(t *testing.T, input, password, algorithm, ivGenerator string) string {
	t.Helper()
	args := []string{"-classpath", javaJarPath(t),
		"org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI",
		fmt.Sprintf("input=%s", input),
		fmt.Sprintf("password=%s", password),
		fmt.Sprintf("algorithm=%s", algorithm)}
	if ivGenerator != "" {
		args = append(args, fmt.Sprintf("ivGeneratorClassName=%s", ivGenerator))
	}
	cmd := exec.Command("java", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Java decrypt failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	result := strings.TrimSpace(lines[len(lines)-1])
	return result
}

// TestPBEWithMD5AndDES_JavaToGo tests that Go can decrypt Java-encrypted data.
func TestPBEWithMD5AndDES_JavaToGo(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithMD5AndDES"
	plaintext := "Hello World"

	// Encrypt with Java
	javaCiphertext := javaEncrypt(t, plaintext, password, algorithm)
	t.Logf("Java encrypted: %s", javaCiphertext)

	// Decrypt with Go
	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	goDecrypted, err := enc.Decrypt(javaCiphertext)
	if err != nil {
		t.Fatalf("Go decrypt of Java ciphertext failed: %v", err)
	}

	if goDecrypted != plaintext {
		t.Fatalf("Java->Go interop failed: got %q, want %q", goDecrypted, plaintext)
	}
	t.Logf("Java->Go interop OK: %q", goDecrypted)
}

// TestPBEWithMD5AndDES_GoToJava tests that Java can decrypt Go-encrypted data.
func TestPBEWithMD5AndDES_GoToJava(t *testing.T) {
	password := "testkey123"
	algorithm := "PBEWithMD5AndDES"
	plaintext := "Hello World"

	// Encrypt with Go
	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	goCiphertext, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Go encrypt failed: %v", err)
	}
	t.Logf("Go encrypted: %s", goCiphertext)

	// Decrypt with Java
	javaDecrypted := javaDecrypt(t, goCiphertext, password, algorithm)

	if javaDecrypted != plaintext {
		t.Fatalf("Go->Java interop failed: got %q, want %q", javaDecrypted, plaintext)
	}
	t.Logf("Go->Java interop OK: %q", javaDecrypted)
}

// TestPBEWithMD5AndDES_Interop_MultipleInputs tests interop with various inputs.
func TestPBEWithMD5AndDES_Interop_MultipleInputs(t *testing.T) {
	password := "mySecretPass"
	algorithm := "PBEWithMD5AndDES"

	inputs := []string{
		"Hello World",
		"a",
		"The quick brown fox jumps over the lazy dog",
		"中文测试",
		"Special chars: !@#$%^&*()",
	}

	enc := NewStandardPBEStringEncryptor()
	enc.SetPassword(password)
	enc.SetAlgorithm(algorithm)

	for _, input := range inputs {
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
