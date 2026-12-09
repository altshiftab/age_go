package age

import (
	"crypto/hpke"
	"crypto/rand"
	"fmt"
	"io"
	"strings"

	"github.com/altshiftab/age_go/pkg/bech32"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
)

// The hybrid post-quantum recipient type: the file key sealed with HPKE (RFC 9180) under the
// MLKEM768-X25519 KEM of draft-ietf-hpke-pq, which is X-Wing, HKDF-SHA256 and ChaCha20-Poly1305.
// A file encrypted to it stays confidential as long as either ML-KEM-768 or X25519 holds.
const (
	hybridKind = "mlkem768x25519"
	hybridInfo = "age-encryption.org/mlkem768x25519"

	// hybridSeedSize is an identity: the seed both halves of the key pair are derived from, and
	// the KEM's serialized private key.
	hybridSeedSize = 32
	// hybridRecipientSize is the KEM's public key: ML-KEM-768's 1184 bytes and X25519's 32.
	hybridRecipientSize = 1216
	// hybridEncSize is the encapsulated key a stanza carries: ML-KEM-768's 1088-byte ciphertext
	// and an X25519 share.
	hybridEncSize = 1120

	// The human-readable parts, in the lower case bech32 decodes to: a recipient is "age1pq1…",
	// and an identity, written in upper case, "AGE-SECRET-KEY-PQ-1…".
	hybridRecipientHrp = "age1pq"
	hybridIdentityHrp  = "age-secret-key-pq-"
)

func hybridSuite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
}

// HybridRecipient is a hybrid post-quantum public key a file can be encrypted to, written
// "age1pq1…": an ML-KEM-768 and an X25519 key, which an attacker has to break both of.
type HybridRecipient struct {
	publicKey hpke.PublicKey
}

// ParseHybridRecipient reads a hybrid recipient as age writes it, "age1pq1" and 1952 more
// characters.
func ParseHybridRecipient(s string) (*HybridRecipient, error) {
	if s == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("recipient"))
	}

	hrp, data, err := bech32.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("bech32 decode: %w", err)
	}
	if hrp != hybridRecipientHrp {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: a hybrid recipient starts with %q, not %q", altshiftErrors.ErrParseError, hrp, hybridRecipientHrp),
		)
	}
	if len(data) != hybridRecipientSize {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: a hybrid recipient is %d bytes, not %d", altshiftErrors.ErrParseError, len(data), hybridRecipientSize),
		)
	}

	kem, _, _ := hybridSuite()
	publicKey, err := kem.NewPublicKey(data)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("%w: mlkem768x25519 new public key: %w", altshiftErrors.ErrParseError, err))
	}

	return &HybridRecipient{publicKey: publicKey}, nil
}

// String writes the recipient as age does.
func (r *HybridRecipient) String() string {
	if r == nil || r.publicKey == nil {
		return ""
	}

	// The human-readable part is a constant Encode accepts, so it cannot fail.
	encoded, err := bech32.Encode(hybridRecipientHrp, r.publicKey.Bytes())
	if err != nil {
		return ""
	}

	return encoded
}

func (r *HybridRecipient) wrap(fileKey []byte) (*stanza, error) {
	return wrapHybrid(fileKey, r)
}

func (r *HybridRecipient) postQuantum() bool {
	return true
}

// HybridIdentity is a hybrid post-quantum private key that decrypts what was encrypted to its
// recipient, written "AGE-SECRET-KEY-PQ-1…".
type HybridIdentity struct {
	privateKey hpke.PrivateKey
}

func newHybridIdentity(seed []byte) (*HybridIdentity, error) {
	kem, _, _ := hybridSuite()
	privateKey, err := kem.NewPrivateKey(seed)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("mlkem768x25519 new private key: %w", err))
	}

	return &HybridIdentity{privateKey: privateKey}, nil
}

// GenerateHybridIdentity makes a new hybrid identity, as age-keygen does: 32 random bytes, which
// both halves of the key pair are derived from.
func GenerateHybridIdentity() (*HybridIdentity, error) {
	seed := make([]byte, hybridSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("rand read (seed): %w", err))
	}

	identity, err := newHybridIdentity(seed)
	if err != nil {
		return nil, fmt.Errorf("new hybrid identity: %w", err)
	}

	return identity, nil
}

// ParseHybridIdentity reads a hybrid identity as age-keygen writes it, "AGE-SECRET-KEY-PQ-1" and 58
// more characters.
func ParseHybridIdentity(s string) (*HybridIdentity, error) {
	if s == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("identity"))
	}

	hrp, data, err := bech32.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("bech32 decode: %w", err)
	}
	if hrp != hybridIdentityHrp {
		// Not the decoded string: it would be most of a secret key.
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: a hybrid identity does not start with %q", altshiftErrors.ErrParseError, strings.ToUpper(hybridIdentityHrp)),
		)
	}
	if len(data) != hybridSeedSize {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: a hybrid identity is %d bytes, not %d", altshiftErrors.ErrParseError, len(data), hybridSeedSize),
		)
	}

	identity, err := newHybridIdentity(data)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("%w: new hybrid identity: %w", altshiftErrors.ErrParseError, err))
	}

	return identity, nil
}

// Recipient returns the identity's public half.
func (i *HybridIdentity) Recipient() *HybridRecipient {
	if i == nil || i.privateKey == nil {
		return nil
	}

	return &HybridRecipient{publicKey: i.privateKey.PublicKey()}
}

// String writes the identity as age-keygen does. It is the secret key: keep it out of logs.
func (i *HybridIdentity) String() string {
	if i == nil || i.privateKey == nil {
		return ""
	}

	seed, err := i.privateKey.Bytes()
	if err != nil {
		return ""
	}
	encoded, err := bech32.Encode(hybridIdentityHrp, seed)
	if err != nil {
		return ""
	}

	return strings.ToUpper(encoded)
}

// wrapHybrid seals the file key to one recipient: the stanza's argument is the encapsulated key,
// and its body the sealed file key.
func wrapHybrid(fileKey []byte, recipient *HybridRecipient) (*stanza, error) {
	if recipient == nil || recipient.publicKey == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("recipient"))
	}

	_, kdf, aead := hybridSuite()
	// Refused for a recipient whose X25519 half is a low-order point, whose shared secret would be
	// zero, as wrapX25519 refuses one: the key parses, since only its length can be checked there.
	enc, sender, err := hpke.NewSender(recipient.publicKey, kdf, aead, []byte(hybridInfo))
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("%w: hpke new sender: %w", altshiftErrors.ErrValidationError, err))
	}
	body, err := sender.Seal(noAdditionalData, fileKey)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("hpke sender seal: %w", err))
	}

	return &stanza{kind: hybridKind, args: []string{b64.EncodeToString(enc)}, body: body}, nil
}

// unwrapHybrid opens the file key from the first hybrid stanza one of the identities matches.
//
// As for X25519, every hybrid stanza is checked before it is tried, and the body's size before it
// is opened, so that a malformed one is a malformed header; stanzas of other kinds are passed over,
// scrypt aside, which is refused beside anything else. An encapsulated key that does not
// decapsulate, as one whose X25519 share gives a shared secret of zero, is a malformed header too:
// it is so whatever the identity.
func unwrapHybrid(stanzas []*stanza, identities []*HybridIdentity) ([]byte, error) {
	if err := checkScryptAlone(stanzas); err != nil {
		return nil, err
	}

	_, kdf, aead := hybridSuite()
	for _, s := range stanzas {
		if s.kind != hybridKind {
			continue
		}

		if len(s.args) != 1 {
			return nil, headerError(fmt.Sprintf("a hybrid stanza has %d arguments, not 1", len(s.args)))
		}
		enc, err := decodeB64(s.args[0])
		if err != nil {
			return nil, fmt.Errorf("decode b64 (encapsulated key): %w", err)
		}
		if len(enc) != hybridEncSize {
			return nil, headerError(fmt.Sprintf("a hybrid encapsulated key is %d bytes, not %d", len(enc), hybridEncSize))
		}
		if len(s.body) != wrappedKeySize {
			return nil, headerError(fmt.Sprintf("a hybrid wrapped key is %d bytes, not %d", len(s.body), wrappedKeySize))
		}

		for _, identity := range identities {
			receiver, err := hpke.NewRecipient(enc, identity.privateKey, kdf, aead, []byte(hybridInfo))
			if err != nil {
				return nil, headerErrorWith("hpke new recipient", err)
			}

			fileKey, err := receiver.Open(noAdditionalData, s.body)
			if err != nil {
				// Sealed to someone else: ML-KEM's decapsulation does not fail for a key it was
				// not made for, it gives one that opens nothing.
				continue
			}

			return fileKey, nil
		}
	}

	return nil, altshiftErrors.NewWithTrace(ErrNoMatch)
}

// NewHybridWriter returns a writer that encrypts what is written to it to the hybrid recipients,
// any of whose identities can decrypt it, and writes the encrypted file to dst. Close completes
// the file; until it is called, the last chunk is still in memory and the file is truncated.
func NewHybridWriter(dst io.Writer, recipients ...*HybridRecipient) (io.WriteCloser, error) {
	generic := make([]Recipient, len(recipients))
	for i, recipient := range recipients {
		if recipient == nil {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("recipient"))
		}
		generic[i] = recipient
	}

	writer, err := NewWriter(dst, generic...)
	if err != nil {
		return nil, fmt.Errorf("new writer: %w", err)
	}

	return writer, nil
}

// NewHybridReader reads the header of the encrypted file in src, unwraps its file key with
// whichever of the hybrid identities it was encrypted to, and returns a reader of the plaintext,
// released a chunk at a time as by NewX25519Reader.
func NewHybridReader(src io.Reader, identities ...*HybridIdentity) (io.Reader, error) {
	if src == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("src"))
	}
	if len(identities) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("identities"))
	}
	for _, identity := range identities {
		if identity == nil || identity.privateKey == nil {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("identity"))
		}
	}

	reader, err := newRecipientReader(src, func(stanzas []*stanza) ([]byte, error) {
		return unwrapHybrid(stanzas, identities)
	})
	if err != nil {
		return nil, fmt.Errorf("new recipient reader: %w", err)
	}

	return reader, nil
}
