package age

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/altshiftab/age_go/pkg/bech32"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
)

// vectorHybridIdentity is the identity of the specification's hybrid vectors.
// testdata/hybrid_vector_recipient is its recipient, as age-keygen -y gives it.
const vectorHybridIdentity = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG"

func vectorHybridRecipient(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("testdata/hybrid_vector_recipient")
	if err != nil {
		t.Fatalf("os read file: %v", err)
	}

	return strings.TrimSpace(string(data))
}

func generateHybridIdentity(t *testing.T) *HybridIdentity {
	t.Helper()

	identity, err := GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("generate hybrid identity: %v", err)
	}

	return identity
}

func encryptHybrid(t *testing.T, plaintext []byte, writeSize int, recipients ...*HybridRecipient) []byte {
	t.Helper()

	var encrypted bytes.Buffer
	writer, err := NewHybridWriter(&encrypted, recipients...)
	if err != nil {
		t.Fatalf("new hybrid writer: %v", err)
	}
	for rest := plaintext; len(rest) > 0; {
		n := min(writeSize, len(rest))
		if _, err := writer.Write(rest[:n]); err != nil {
			t.Fatalf("write: %v", err)
		}
		rest = rest[n:]
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	return encrypted.Bytes()
}

func decryptHybrid(encrypted []byte, identities ...*HybridIdentity) ([]byte, error) {
	reader, err := NewHybridReader(bytes.NewReader(encrypted), identities...)
	if err != nil {
		return nil, err
	}

	return readReleased(reader)
}

func TestParseHybridIdentity(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "the specification's identity", input: vectorHybridIdentity},
		{name: "in lower case", input: strings.ToLower(vectorHybridIdentity)},
		{name: "an X25519 identity", input: vectorIdentity, wantErr: true},
		{name: "a broken checksum", input: vectorHybridIdentity[:len(vectorHybridIdentity)-1] + "Q", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			identity, err := ParseHybridIdentity(testCase.input)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("parse hybrid identity: %v, want error %t", err, testCase.wantErr)
			}
			if err != nil {
				if testCase.input != "" && !errors.Is(err, altshiftErrors.ErrParseError) {
					t.Errorf("parse hybrid identity: %v, want a parse error", err)
				}
				return
			}
			if identity.String() != vectorHybridIdentity {
				t.Errorf("written back as %q", identity.String())
			}
			// The derivation of the public half, against the reference.
			if got := identity.Recipient().String(); got != vectorHybridRecipient(t) {
				t.Errorf("recipient %.20s…, want age-keygen's %.20s…", got, vectorHybridRecipient(t))
			}
		})
	}
}

func TestParseHybridRecipient(t *testing.T) {
	t.Parallel()

	recipient := vectorHybridRecipient(t)
	_, key, err := bech32.Decode(recipient)
	if err != nil {
		t.Fatalf("bech32 decode: %v", err)
	}
	if key == nil {
		t.Fatal("bech32 decode: no data")
	}
	encode := func(hrp string, data []byte) string {
		encoded, err := bech32.Encode(hrp, data)
		if err != nil {
			t.Fatalf("bech32 encode: %v", err)
		}
		return encoded
	}

	testCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "the specification's recipient", input: recipient},
		{name: "in upper case", input: strings.ToUpper(recipient)},
		{name: "an X25519 recipient", input: vectorRecipient, wantErr: true},
		{name: "an identity", input: vectorHybridIdentity, wantErr: true},
		{name: "a byte short", input: encode(hybridRecipientHrp, key[:len(key)-1]), wantErr: true},
		{name: "another human-readable part", input: encode("age1pr", key), wantErr: true},
		{name: "a broken checksum", input: recipient[:len(recipient)-1] + "q", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := ParseHybridRecipient(testCase.input)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("parse hybrid recipient: %v, want error %t", err, testCase.wantErr)
			}
			if err == nil && parsed.String() != recipient {
				t.Errorf("written back as %.20s…", parsed.String())
			}
			if err != nil && testCase.input != "" && !errors.Is(err, altshiftErrors.ErrParseError) {
				t.Errorf("parse hybrid recipient: %v, want a parse error", err)
			}
		})
	}
}

func TestHybridRoundTrip(t *testing.T) {
	t.Parallel()

	testCases := roundTripCases(generateHybridIdentity(t), generateHybridIdentity(t), (*HybridIdentity).Recipient)
	testRoundTrips(t, testCases, encryptHybrid, decryptHybrid)
}

func TestHybridRefuses(t *testing.T) {
	t.Parallel()

	identity := generateHybridIdentity(t)
	stranger := generateHybridIdentity(t)
	encrypted := encryptHybrid(t, []byte("the backup"), 64, identity.Recipient())
	x25519Encrypted := encryptX25519(t, []byte("the backup"), 64, generateIdentity(t).Recipient())
	scryptEncrypted := encrypt(t, []byte("the backup"), 64)

	testCases := []struct {
		name      string
		encrypted []byte
		identity  *HybridIdentity
		wantErr   error
	}{
		{name: "an identity it was not encrypted to", encrypted: encrypted, identity: stranger, wantErr: ErrNoMatch},
		{name: "an X25519-encrypted file", encrypted: x25519Encrypted, identity: identity, wantErr: ErrNoMatch},
		{name: "a passphrase-encrypted file", encrypted: scryptEncrypted, identity: identity, wantErr: ErrNoMatch},
		{name: "a truncated header", encrypted: encrypted[:20], identity: identity, wantErr: ErrHeader},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			_, err := decryptHybrid(testCase.encrypted, testCase.identity)
			if !errors.Is(err, testCase.wantErr) {
				t.Errorf("decrypt: %v, want %v", err, testCase.wantErr)
			}
		})
	}

	// And the other way round: an X25519 identity finds nothing in a hybrid file.
	if _, err := decryptX25519(encrypted, generateIdentity(t)); !errors.Is(err, ErrNoMatch) {
		t.Errorf("decrypt a hybrid file as X25519: %v, want %v", err, ErrNoMatch)
	}
}

// TestHybridLowOrderRecipient checks that a recipient whose X25519 half is a low-order point,
// which parses, is refused as invalid when a file is encrypted to it, and nothing is written.
func TestHybridLowOrderRecipient(t *testing.T) {
	t.Parallel()

	_, key, err := bech32.Decode(vectorHybridRecipient(t))
	if err != nil {
		t.Fatalf("bech32 decode: %v", err)
	}
	if len(key) != hybridRecipientSize {
		t.Fatalf("bech32 decode: %d bytes", len(key))
	}
	clear(key[hybridRecipientSize-32:])
	encoded, err := bech32.Encode(hybridRecipientHrp, key)
	if err != nil {
		t.Fatalf("bech32 encode: %v", err)
	}
	recipient, err := ParseHybridRecipient(encoded)
	if err != nil {
		t.Fatalf("parse hybrid recipient: %v", err)
	}

	var encrypted bytes.Buffer
	if _, err := NewHybridWriter(&encrypted, recipient); !errors.Is(err, altshiftErrors.ErrValidationError) {
		t.Errorf("new hybrid writer: %v, want a validation error", err)
	}
	if encrypted.Len() != 0 {
		t.Errorf("wrote %d bytes", encrypted.Len())
	}
}

func TestHybridRejectsArguments(t *testing.T) {
	t.Parallel()

	identity := generateHybridIdentity(t)
	encrypted := encryptHybrid(t, []byte("the backup"), 64, identity.Recipient())

	testRejectsArguments(t, argumentCases(NewHybridWriter, NewHybridReader, identity, &HybridIdentity{}, identity.Recipient(), &HybridRecipient{}, encrypted))
}

// TestHybridAgeCommand checks interoperability with the reference implementation in both
// directions, as TestX25519AgeCommand does for X25519: what this package encrypts to a hybrid
// recipient, age decrypts with the identity, and the other way round, with keys made by either
// side.
func TestHybridAgeCommand(t *testing.T) {
	t.Parallel()
	requireAgeKeygen(t)
	// age-keygen makes hybrid keys from age 1.3 on, asked with -pq; from 1.4 unasked too.
	probe := filepath.Join(t.TempDir(), "probe.identity")
	if err := exec.CommandContext(t.Context(), "age-keygen", "-pq", "-o", probe).Run(); err != nil {
		t.Skipf("age-keygen makes no hybrid keys: %v", err)
	}

	plaintext := randomPlaintext(t, 2*chunkSize+777)

	t.Run("this package to age", func(t *testing.T) {
		t.Parallel()

		identity := generateHybridIdentity(t)
		checkAgeDecrypts(t, identity.String(), identity.Recipient().String(), encryptHybrid(t, plaintext, 1000, identity.Recipient()), plaintext)
	})

	t.Run("age to this package", func(t *testing.T) {
		t.Parallel()

		line, recipient, encrypted := ageEncrypts(t, []string{"-pq"}, "AGE-SECRET-KEY-PQ-1", plaintext)
		identity, err := ParseHybridIdentity(line)
		if err != nil {
			t.Fatalf("parse hybrid identity: %v", err)
		}
		if identity.Recipient().String() != recipient {
			t.Errorf("this package derives %.20s…, age-keygen -y %.20s…", identity.Recipient().String(), recipient)
		}

		decrypted, err := decryptHybrid(encrypted, identity)
		if err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Errorf("decrypted %d bytes that differ from the %d age encrypted", len(decrypted), len(plaintext))
		}
	})
}
