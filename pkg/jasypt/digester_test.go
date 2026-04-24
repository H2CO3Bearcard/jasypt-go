package jasypt

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// javaDigest uses the Java jasypt CLI to compute a digest.
func javaDigest(t *testing.T, input, algorithm string) string {
	t.Helper()
	cmd := exec.Command("java", "-classpath", javaJarPath(t),
		"org.jasypt.intf.cli.JasyptStringDigestCLI",
		fmt.Sprintf("input=%s", input),
		fmt.Sprintf("algorithm=%s", algorithm))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Java digest failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func TestDigester_GoRoundTrip(t *testing.T) {
	algorithms := []string{"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			d := NewStandardStringDigester()
			d.SetAlgorithm(alg)

			input := "Hello World"
			digest, err := d.Digest(input)
			if err != nil {
				t.Fatalf("Digest failed: %v", err)
			}

			matches, err := d.Matches(input, digest)
			if err != nil {
				t.Fatalf("Matches failed: %v", err)
			}
			if !matches {
				t.Fatalf("Digest does not match for algorithm %s", alg)
			}

			// Verify non-matching
			matches, err = d.Matches("Wrong input", digest)
			if err != nil {
				t.Fatalf("Matches failed: %v", err)
			}
			if matches {
				t.Fatalf("Digest should not match for wrong input")
			}
		})
	}
}

func TestDigester_JavaDigestGoMatches(t *testing.T) {
	algorithms := []string{"MD5", "SHA-1", "SHA-256"}

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
		"The quick brown fox jumps over the lazy dog",
	}

	for _, alg := range algorithms {
		for _, input := range inputs {
			t.Run(fmt.Sprintf("%s_%s", alg, input), func(t *testing.T) {
				// Compute digest with Java
				javaDigestStr := javaDigest(t, input, alg)
				t.Logf("Java digest (%s): %s", alg, javaDigestStr)

				// Verify with Go
				d := NewStandardStringDigester()
				d.SetAlgorithm(alg)

				matches, err := d.Matches(input, javaDigestStr)
				if err != nil {
					t.Fatalf("Go Matches failed: %v", err)
				}
				if !matches {
					t.Fatalf("Go could not match Java digest for %s/%q", alg, input)
				}
			})
		}
	}
}

func TestDigester_MultipleInputs(t *testing.T) {
	d := NewStandardStringDigester()
	d.SetAlgorithm("SHA-256")

	inputs := []string{
		"Hello World",
		"a",
		"中文测试",
		"Special chars: !@#$%^&*()",
		"🎉🎊",
	}

	for _, input := range inputs {
		t.Run(input, func(t *testing.T) {
			digest, err := d.Digest(input)
			if err != nil {
				t.Fatalf("Digest failed: %v", err)
			}

			matches, err := d.Matches(input, digest)
			if err != nil {
				t.Fatalf("Matches failed: %v", err)
			}
			if !matches {
				t.Fatalf("Digest does not match")
			}
		})
	}
}
