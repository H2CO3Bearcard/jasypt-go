package jasypt

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"sync"
)

const (
	defaultDigestAlgorithm  = "MD5"
	defaultDigestIterations = 1000
	defaultDigestSaltSize   = 8
)

// digestAlgorithms maps algorithm names to hash constructors.
var digestAlgorithms = map[string]func() hash.Hash{
	"MD5":         md5.New,
	"SHA-1":       sha1.New,
	"SHA-224":     sha256.New224,
	"SHA-256":     sha256.New,
	"SHA-384":     sha512.New384,
	"SHA-512":     sha512.New,
	"SHA-512/224": sha512.New512_224,
	"SHA-512/256": sha512.New512_256,
}

// StandardByteDigester performs byte-level message digesting.
// This is the Go equivalent of org.jasypt.digest.StandardByteDigester.
type StandardByteDigester struct {
	mu                                           sync.Mutex
	algorithm                                    string
	iterations                                   int
	saltSizeBytes                                int
	saltGenerator                                SaltGenerator
	invertPositionOfSaltInMessageBeforeDigesting bool
	invertPositionOfPlainSaltInEncryptionResults bool
	initialized                                  bool
	hashFunc                                     func() hash.Hash
	digestLengthBytes                            int
}

// NewStandardByteDigester creates a new digester with default settings.
func NewStandardByteDigester() *StandardByteDigester {
	return &StandardByteDigester{
		algorithm:     defaultDigestAlgorithm,
		iterations:    defaultDigestIterations,
		saltSizeBytes: defaultDigestSaltSize,
		saltGenerator: &RandomSaltGenerator{},
	}
}

func (d *StandardByteDigester) SetAlgorithm(algorithm string) {
	d.algorithm = algorithm
}

func (d *StandardByteDigester) SetIterations(iterations int) {
	d.iterations = iterations
}

func (d *StandardByteDigester) SetSaltSizeBytes(saltSizeBytes int) {
	d.saltSizeBytes = saltSizeBytes
}

func (d *StandardByteDigester) SetSaltGenerator(sg SaltGenerator) {
	d.saltGenerator = sg
}

func (d *StandardByteDigester) SetInvertPositionOfSaltInMessageBeforeDigesting(invert bool) {
	d.invertPositionOfSaltInMessageBeforeDigesting = invert
}

func (d *StandardByteDigester) SetInvertPositionOfPlainSaltInEncryptionResults(invert bool) {
	d.invertPositionOfPlainSaltInEncryptionResults = invert
}

func (d *StandardByteDigester) initialize() error {
	if d.initialized {
		return nil
	}

	hf, ok := digestAlgorithms[d.algorithm]
	if !ok {
		return fmt.Errorf("unsupported digest algorithm: %s", d.algorithm)
	}
	d.hashFunc = hf

	// Compute digest length
	h := hf()
	d.digestLengthBytes = h.Size()

	d.initialized = true
	return nil
}

// Digest computes the digest of a message.
func (d *StandardByteDigester) Digest(message []byte) ([]byte, error) {
	if message == nil {
		return nil, nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.initialize(); err != nil {
		return nil, err
	}

	var salt []byte
	var err error
	if d.saltSizeBytes > 0 {
		salt, err = d.saltGenerator.GenerateSalt(d.saltSizeBytes)
		if err != nil {
			return nil, err
		}
	}

	return d.doDigest(message, salt)
}

func (d *StandardByteDigester) doDigest(message, salt []byte) ([]byte, error) {
	h := d.hashFunc()

	if salt != nil {
		if !d.invertPositionOfSaltInMessageBeforeDigesting {
			// Salt before message (default)
			h.Write(salt)
			h.Write(message)
		} else {
			// Message before salt
			h.Write(message)
			h.Write(salt)
		}
	} else {
		h.Write(message)
	}

	digest := h.Sum(nil)

	for i := 1; i < d.iterations; i++ {
		h.Reset()
		h.Write(digest)
		digest = h.Sum(digest[:0])
	}

	// Prepend or append plain salt if the salt generator says so
	if d.saltGenerator.IncludePlainSaltInEncryptionResults() && salt != nil {
		if !d.invertPositionOfPlainSaltInEncryptionResults {
			// Salt before digest (default)
			return appendArrays(salt, digest), nil
		}
		// Digest before salt
		return appendArrays(digest, salt), nil
	}

	return digest, nil
}

// Matches checks if a message matches a given digest.
func (d *StandardByteDigester) Matches(message, digest []byte) (bool, error) {
	if message == nil {
		return digest == nil, nil
	}
	if digest == nil {
		return false, nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.initialize(); err != nil {
		return false, err
	}

	// Extract salt from digest if included
	var salt []byte
	if d.saltSizeBytes > 0 {
		if d.saltGenerator.IncludePlainSaltInEncryptionResults() {
			digestSaltSize := d.saltSizeBytes
			if d.digestLengthBytes > 0 {
				if len(digest) < d.digestLengthBytes {
					return false, fmt.Errorf("digest too short")
				}
				digestSaltSize = len(digest) - d.digestLengthBytes
			} else {
				if len(digest) < d.saltSizeBytes {
					return false, fmt.Errorf("digest too short")
				}
			}

			if !d.invertPositionOfPlainSaltInEncryptionResults {
				// Salt is at the beginning
				salt = digest[:digestSaltSize]
			} else {
				// Salt is at the end
				salt = digest[len(digest)-digestSaltSize:]
			}
		} else {
			var err error
			salt, err = d.saltGenerator.GenerateSalt(d.saltSizeBytes)
			if err != nil {
				return false, err
			}
		}
	}

	// Recompute digest with extracted salt
	recomputed, err := d.doDigest(message, salt)
	if err != nil {
		return false, err
	}

	return constantTimeEqual(recomputed, digest), nil
}

// StandardStringDigester performs string-level message digesting.
// This is the Go equivalent of org.jasypt.digest.StandardStringDigester.
type StandardStringDigester struct {
	byteDigester                *StandardByteDigester
	stringOutputTypeBase64      bool
	unicodeNormalizationIgnored bool
	prefix                      string
	suffix                      string
}

// NewStandardStringDigester creates a new string digester with default settings.
func NewStandardStringDigester() *StandardStringDigester {
	return &StandardStringDigester{
		byteDigester:           NewStandardByteDigester(),
		stringOutputTypeBase64: true,
	}
}

func (d *StandardStringDigester) SetAlgorithm(algorithm string) {
	d.byteDigester.SetAlgorithm(algorithm)
}

func (d *StandardStringDigester) SetIterations(iterations int) {
	d.byteDigester.SetIterations(iterations)
}

func (d *StandardStringDigester) SetSaltSizeBytes(saltSizeBytes int) {
	d.byteDigester.SetSaltSizeBytes(saltSizeBytes)
}

func (d *StandardStringDigester) SetSaltGenerator(sg SaltGenerator) {
	d.byteDigester.SetSaltGenerator(sg)
}

func (d *StandardStringDigester) SetStringOutputType(outputType string) {
	d.stringOutputTypeBase64 = toUpperASCII(outputType) != "HEXADECIMAL"
}

func (d *StandardStringDigester) SetUnicodeNormalizationIgnored(ignored bool) {
	d.unicodeNormalizationIgnored = ignored
}

func (d *StandardStringDigester) SetPrefix(prefix string) {
	d.prefix = prefix
}

func (d *StandardStringDigester) SetSuffix(suffix string) {
	d.suffix = suffix
}

func (d *StandardStringDigester) SetInvertPositionOfSaltInMessageBeforeDigesting(invert bool) {
	d.byteDigester.SetInvertPositionOfSaltInMessageBeforeDigesting(invert)
}

func (d *StandardStringDigester) SetInvertPositionOfPlainSaltInEncryptionResults(invert bool) {
	d.byteDigester.SetInvertPositionOfPlainSaltInEncryptionResults(invert)
}

// Digest computes the digest of a string message.
func (d *StandardStringDigester) Digest(message string) (string, error) {
	if message == "" {
		return "", nil
	}

	normalizedMessage := message
	if !d.unicodeNormalizationIgnored {
		normalizedMessage = normalizeToNFC(message)
	}

	messageBytes := []byte(normalizedMessage)
	digestBytes, err := d.byteDigester.Digest(messageBytes)
	if err != nil {
		return "", err
	}

	var result string
	if d.stringOutputTypeBase64 {
		encoded := encodeBase64(digestBytes)
		result = string(encoded)
	} else {
		result = toHexadecimal(digestBytes)
	}

	if d.prefix != "" {
		result = d.prefix + result
	}
	if d.suffix != "" {
		result = result + d.suffix
	}

	return result, nil
}

// Matches checks if a message matches a given digest string.
func (d *StandardStringDigester) Matches(message, digest string) (bool, error) {
	processedDigest := digest

	// Strip prefix
	if d.prefix != "" {
		if len(processedDigest) < len(d.prefix) || processedDigest[:len(d.prefix)] != d.prefix {
			return false, fmt.Errorf("digest does not start with expected prefix")
		}
		processedDigest = processedDigest[len(d.prefix):]
	}

	// Strip suffix
	if d.suffix != "" {
		if len(processedDigest) < len(d.suffix) || processedDigest[len(processedDigest)-len(d.suffix):] != d.suffix {
			return false, fmt.Errorf("digest does not end with expected suffix")
		}
		processedDigest = processedDigest[:len(processedDigest)-len(d.suffix)]
	}

	if message == "" {
		return processedDigest == "", nil
	}
	if processedDigest == "" {
		return false, nil
	}

	normalizedMessage := message
	if !d.unicodeNormalizationIgnored {
		normalizedMessage = normalizeToNFC(message)
	}

	messageBytes := []byte(normalizedMessage)

	var digestBytes []byte
	var err error
	if d.stringOutputTypeBase64 {
		digestBytes, err = decodeBase64([]byte(processedDigest))
		if err != nil {
			return false, fmt.Errorf("failed to decode base64 digest: %w", err)
		}
	} else {
		digestBytes, err = fromHexadecimal(processedDigest)
		if err != nil {
			return false, fmt.Errorf("failed to decode hex digest: %w", err)
		}
	}

	return d.byteDigester.Matches(messageBytes, digestBytes)
}
