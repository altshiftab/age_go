package age

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/altshiftab/age_go/pkg/bech32"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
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

// argumentCase is a call that should be refused for one argument, named by the nil_error or
// empty_error it returns.
type argumentCase struct {
	name      string
	call      func() error
	wantField string
}

// argumentCases are the calls to one kind of recipient's writer and reader that each break one
// argument: a missing destination, source, recipient or identity, a nil one, and an empty one.
// encrypted is a file encrypted to identity, which the reader could otherwise decrypt.
func argumentCases[R any, I any](
	newWriter func(io.Writer, ...R) (io.WriteCloser, error),
	newReader func(io.Reader, ...I) (io.Reader, error),
	identity I,
	emptyIdentity I,
	recipient R,
	emptyRecipient R,
	encrypted []byte,
) []*argumentCase {
	var nilRecipient R
	var nilIdentity I
	writer := func(dst io.Writer, recipients ...R) func() error {
		return func() error {
			_, err := newWriter(dst, recipients...)
			return err
		}
	}
	reader := func(src io.Reader, identities ...I) func() error {
		return func() error {
			_, err := newReader(src, identities...)
			return err
		}
	}

	return []*argumentCase{
		{name: "a writer with no recipients", wantField: "recipients", call: writer(&bytes.Buffer{})},
		{name: "a writer with no destination", wantField: "dst", call: writer(nil, recipient)},
		{name: "a writer with a nil recipient", wantField: "recipient", call: writer(&bytes.Buffer{}, nilRecipient)},
		{name: "a writer with an empty recipient", wantField: "recipient", call: writer(&bytes.Buffer{}, emptyRecipient)},
		{name: "a reader with no source", wantField: "src", call: reader(nil, identity)},
		{name: "a reader with no identities", wantField: "identities", call: reader(bytes.NewReader(encrypted))},
		{name: "a reader with a nil identity", wantField: "identity", call: reader(bytes.NewReader(encrypted), nilIdentity)},
		{name: "a reader with an empty identity", wantField: "identity", call: reader(bytes.NewReader(encrypted), emptyIdentity)},
	}
}

// testRejectsArguments runs calls that each break one argument check, past every other: a reader
// is given a file it could otherwise decrypt, so that the check is what refuses it.
func testRejectsArguments(t *testing.T, testCases []*argumentCase) {
	t.Helper()

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			err := testCase.call()
			field := ""
			if nilErr, ok := errors.AsType[*nil_error.Error](err); ok {
				field = "nil " + nilErr.Field
			} else if emptyErr, ok := errors.AsType[*empty_error.Error](err); ok {
				field = "empty " + emptyErr.Field
			}
			if !strings.HasSuffix(field, " "+testCase.wantField) {
				t.Errorf("%v, want an error naming %s", err, testCase.wantField)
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

	// A recipient of each kind a byte short, its checksum right.
	short := func(recipient string) string {
		hrp, key, err := bech32.Decode(recipient)
		if err != nil {
			t.Fatalf("bech32 decode: %v", err)
		}
		if len(key) == 0 {
			t.Fatal("bech32 decode: no data")
		}
		encoded, err := bech32.Encode(hrp, key[:len(key)-1])
		if err != nil {
			t.Fatalf("bech32 encode: %v", err)
		}
		return encoded
	}

	testCases := []struct {
		name       string
		input      string
		wantHybrid bool
		wantErr    bool
	}{
		{name: "a hybrid recipient", input: vectorHybridRecipient(t), wantHybrid: true},
		{name: "an X25519 recipient", input: vectorRecipient},
		{name: "a hybrid recipient a byte short", input: short(vectorHybridRecipient(t)), wantErr: true},
		{name: "an X25519 recipient a byte short", input: short(vectorRecipient), wantErr: true},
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
				if testCase.input != "" && !errors.Is(err, altshiftErrors.ErrParseError) {
					t.Errorf("parse recipient: %v, want a parse error", err)
				}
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

// TestReadersRefuseScryptBesideAnother checks that a recipient's reader refuses a header with a
// scrypt stanza beside its own, in either order, as a malformed header: a passphrase is meant to be
// a file's only key.
func TestReadersRefuseScryptBesideAnother(t *testing.T) {
	t.Parallel()

	hybrid := generateHybridIdentity(t)
	x25519 := generateIdentity(t)
	fileKey := randomPlaintext(t, fileKeySize)
	stanzaOf := func(stanza *stanza, err error) *stanza {
		if err != nil {
			t.Fatalf("wrap: %v", err)
		}
		return stanza
	}
	scryptStanza := stanzaOf(wrapScrypt(fileKey, testPassphrase, testWorkFactor))
	hybridStanza := stanzaOf(hybrid.Recipient().wrap(fileKey))
	x25519Stanza := stanzaOf(x25519.Recipient().wrap(fileKey))
	file := func(stanzas ...*stanza) []byte {
		var encrypted bytes.Buffer
		writer, err := newFileWriter(&encrypted, fileKey, stanzas)
		if err != nil {
			t.Fatalf("new file writer: %v", err)
		}
		if _, err := writer.Write([]byte("the backup")); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		return encrypted.Bytes()
	}

	testCases := []struct {
		name    string
		decrypt func() ([]byte, error)
	}{
		{name: "hybrid, scrypt first", decrypt: func() ([]byte, error) { return decryptHybrid(file(scryptStanza, hybridStanza), hybrid) }},
		{name: "hybrid, scrypt last", decrypt: func() ([]byte, error) { return decryptHybrid(file(hybridStanza, scryptStanza), hybrid) }},
		{name: "X25519, scrypt first", decrypt: func() ([]byte, error) { return decryptX25519(file(scryptStanza, x25519Stanza), x25519) }},
		{name: "X25519, scrypt last", decrypt: func() ([]byte, error) { return decryptX25519(file(x25519Stanza, scryptStanza), x25519) }},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if _, err := testCase.decrypt(); !errors.Is(err, ErrHeader) {
				t.Errorf("decrypt: %v, want %v", err, ErrHeader)
			}
		})
	}

	// The file is otherwise sound: without the scrypt stanza, it decrypts.
	if decrypted, err := decryptHybrid(file(hybridStanza), hybrid); err != nil || string(decrypted) != "the backup" {
		t.Errorf("decrypt without the scrypt stanza: %q, %v", decrypted, err)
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
