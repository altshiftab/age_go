package age

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
)

// roundTripCase is one round trip through the writer and the reader of one kind of recipient.
type roundTripCase[R any, I any] struct {
	name       string
	size       int
	writeSize  int
	recipients []R
	identities []I
}

// roundTripCases are the round trips every kind of recipient makes, with two identities of the
// kind: an empty file, a chunk exactly, several chunks written a byte at a time, the second of two
// recipients, and the right one of two identities.
func roundTripCases[R any, I any](first I, second I, recipient func(I) R) []roundTripCase[R, I] {
	return []roundTripCase[R, I]{
		{name: "empty", size: 0, writeSize: 1, recipients: []R{recipient(first)}, identities: []I{first}},
		{name: "one chunk exactly", size: chunkSize, writeSize: 4096, recipients: []R{recipient(first)}, identities: []I{first}},
		{name: "several chunks, byte by byte", size: 2*chunkSize + 3, writeSize: 1, recipients: []R{recipient(first)}, identities: []I{first}},
		{name: "the second of two recipients", size: 1000, writeSize: 7, recipients: []R{recipient(first), recipient(second)}, identities: []I{second}},
		{name: "the right one of two identities", size: 1000, writeSize: 1000, recipients: []R{recipient(second)}, identities: []I{first, second}},
	}
}

func testRoundTrips[R any, I any](
	t *testing.T,
	testCases []roundTripCase[R, I],
	encrypt func(*testing.T, []byte, int, ...R) []byte,
	decrypt func([]byte, ...I) ([]byte, error),
) {
	t.Helper()

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			plaintext := randomPlaintext(t, testCase.size)
			encrypted := encrypt(t, plaintext, testCase.writeSize, testCase.recipients...)

			decrypted, err := decrypt(encrypted, testCase.identities...)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("decrypted %d bytes that differ from the %d encrypted", len(decrypted), len(plaintext))
			}
		})
	}
}

func requireAgeKeygen(t *testing.T) {
	t.Helper()

	for _, name := range []string{"age", "age-keygen"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
}

// checkAgeDecrypts has the reference implementation read an identity this package wrote:
// age-keygen -y must derive the recipient this package does, and age decrypt what this package
// encrypted to it.
func checkAgeDecrypts(t *testing.T, identity string, recipient string, encrypted []byte, plaintext []byte) {
	t.Helper()

	directory := t.TempDir()
	identityPath := filepath.Join(directory, "identity")
	encryptedPath := filepath.Join(directory, "encrypted.age")
	if err := os.WriteFile(identityPath, []byte(identity+"\n"), 0o600); err != nil {
		t.Fatalf("os write file (identity): %v", err)
	}
	if err := os.WriteFile(encryptedPath, encrypted, 0o600); err != nil {
		t.Fatalf("os write file: %v", err)
	}

	if got := strings.TrimSpace(string(runCommand(t, "age-keygen", "-y", identityPath))); got != recipient {
		t.Errorf("age-keygen -y gives %.20s…, this package %.20s…", got, recipient)
	}

	decrypted := runCommand(t, "age", "--decrypt", "--identity", identityPath, encryptedPath)
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("age decrypted %d bytes that differ from the %d encrypted", len(decrypted), len(plaintext))
	}
}

// ageEncrypts has age-keygen make an identity, with the arguments given, and age encrypt the
// plaintext to its recipient. It returns the line of the key file that starts with prefix, the
// identity, with the recipient and the encrypted file.
func ageEncrypts(t *testing.T, keygenArguments []string, prefix string, plaintext []byte) (string, string, []byte) {
	t.Helper()

	directory := t.TempDir()
	identityPath := filepath.Join(directory, "identity")
	plaintextPath := filepath.Join(directory, "plaintext")
	runCommand(t, "age-keygen", append(keygenArguments, "-o", identityPath)...)
	if err := os.WriteFile(plaintextPath, plaintext, 0o600); err != nil {
		t.Fatalf("os write file: %v", err)
	}

	recipient := strings.TrimSpace(string(runCommand(t, "age-keygen", "-y", identityPath)))
	encrypted := runCommand(t, "age", "--encrypt", "--recipient", recipient, plaintextPath)

	keyFile, err := os.ReadFile(identityPath) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatalf("os read file: %v", err)
	}
	for line := range strings.SplitSeq(string(keyFile), "\n") {
		if strings.HasPrefix(line, prefix) {
			return line, recipient, encrypted
		}
	}
	t.Fatalf("age-keygen wrote no line starting %q", prefix)

	return "", "", nil
}

func TestParseRecipient(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		input      string
		wantHybrid bool
		wantErr    bool
	}{
		{name: "a hybrid recipient", input: vectorHybridRecipient(t), wantHybrid: true},
		{name: "an X25519 recipient", input: vectorRecipient},
		{name: "an X25519 identity", input: vectorIdentity, wantErr: true},
		{name: "a hybrid identity", input: vectorHybridIdentity, wantErr: true},
		{name: "not bech32", input: "age1", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recipient, err := ParseRecipient(testCase.input)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("parse recipient: %v, want error %t", err, testCase.wantErr)
			}
			if err != nil {
				return
			}
			if _, hybrid := recipient.(*HybridRecipient); hybrid != testCase.wantHybrid {
				t.Errorf("parsed a %T", recipient)
			}
			if recipient.String() != testCase.input {
				t.Errorf("written back as %.20s…", recipient.String())
			}
		})
	}
}

func TestNewWriter(t *testing.T) {
	t.Parallel()

	hybrid := generateHybridIdentity(t)
	x25519 := generateIdentity(t)

	testCases := []struct {
		name       string
		recipients []Recipient
		wantFail   bool
		wantErr    error
	}{
		{name: "hybrid recipients", recipients: []Recipient{hybrid.Recipient(), generateHybridIdentity(t).Recipient()}},
		{name: "X25519 recipients", recipients: []Recipient{x25519.Recipient()}},
		{name: "a hybrid and an X25519 recipient", recipients: []Recipient{hybrid.Recipient(), x25519.Recipient()}, wantFail: true, wantErr: altshiftErrors.ErrValidationError},
		{name: "an X25519 and a hybrid recipient", recipients: []Recipient{x25519.Recipient(), hybrid.Recipient()}, wantFail: true, wantErr: altshiftErrors.ErrValidationError},
		{name: "none", wantFail: true},
		{name: "a nil recipient", recipients: []Recipient{nil}, wantFail: true},
		{name: "an empty hybrid recipient", recipients: []Recipient{&HybridRecipient{}}, wantFail: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var encrypted bytes.Buffer
			writer, err := NewWriter(&encrypted, testCase.recipients...)
			if (err != nil) != testCase.wantFail {
				t.Fatalf("new writer: %v, want failure %t", err, testCase.wantFail)
			}
			if err != nil {
				if testCase.wantErr != nil && !errors.Is(err, testCase.wantErr) {
					t.Errorf("new writer: %v, want %v", err, testCase.wantErr)
				}
				if encrypted.Len() != 0 {
					t.Errorf("wrote %d bytes before refusing", encrypted.Len())
				}
				return
			}

			if _, err := writer.Write([]byte("the backup")); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			var decrypted []byte
			if _, hybridFile := testCase.recipients[0].(*HybridRecipient); hybridFile {
				decrypted, err = decryptHybrid(encrypted.Bytes(), hybrid)
			} else {
				decrypted, err = decryptX25519(encrypted.Bytes(), x25519)
			}
			if err != nil || string(decrypted) != "the backup" {
				t.Errorf("decrypt: %q, %v", decrypted, err)
			}
		})
	}
}
