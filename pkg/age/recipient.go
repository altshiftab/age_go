package age

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/altshiftab/age_go/pkg/bech32"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
)

// Recipient is a public key a file can be encrypted to: an *X25519Recipient or a
// *HybridRecipient. It lets a program take either from its configuration, as ParseRecipient reads
// them, and encrypt with NewWriter.
type Recipient interface {
	// String writes the recipient as age does.
	String() string

	wrap(fileKey []byte) (*stanza, error)
	postQuantum() bool
}

// ParseRecipient reads a recipient of either kind as age writes it: "age1pq1…" is a hybrid
// post-quantum recipient, any other "age1…" an X25519 one.
func ParseRecipient(s string) (Recipient, error) {
	if s == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("recipient"))
	}

	hrp, _, err := bech32.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("bech32 decode: %w", err)
	}
	switch hrp {
	case hybridRecipientHrp:
		recipient, err := ParseHybridRecipient(s)
		if err != nil {
			return nil, fmt.Errorf("parse hybrid recipient: %w", err)
		}
		return recipient, nil
	case recipientHrp:
		recipient, err := ParseX25519Recipient(s)
		if err != nil {
			return nil, fmt.Errorf("parse x25519 recipient: %w", err)
		}
		return recipient, nil
	default:
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: a recipient starts with %q or %q, not %q", altshiftErrors.ErrParseError, recipientHrp, hybridRecipientHrp, hrp),
		)
	}
}

// NewWriter returns a writer that encrypts what is written to it to the recipients, any of whose
// identities can decrypt it, and writes the encrypted file to dst. Close completes the file; until
// it is called, the last chunk is still in memory and the file is truncated.
//
// The recipients are all hybrid or all X25519. A file encrypted to both would be no harder to open
// than its X25519 stanza, which a quantum computer could, so the two are refused together, as the
// age command refuses them.
func NewWriter(dst io.Writer, recipients ...Recipient) (io.WriteCloser, error) {
	if dst == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("dst"))
	}
	if len(recipients) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("recipients"))
	}
	for _, recipient := range recipients {
		if recipient == nil {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("recipient"))
		}
		if recipient.postQuantum() != recipients[0].postQuantum() {
			return nil, altshiftErrors.NewWithTrace(
				fmt.Errorf("%w: hybrid and X25519 recipients together", altshiftErrors.ErrValidationError),
			)
		}
	}

	fileKey := make([]byte, fileKeySize)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("rand read (file key): %w", err))
	}

	stanzas := make([]*stanza, 0, len(recipients))
	for _, recipient := range recipients {
		wrapped, err := recipient.wrap(fileKey)
		if err != nil {
			return nil, fmt.Errorf("wrap: %w", err)
		}
		stanzas = append(stanzas, wrapped)
	}

	writer, err := newFileWriter(dst, fileKey, stanzas)
	if err != nil {
		return nil, fmt.Errorf("new file writer: %w", err)
	}

	return writer, nil
}

// newFileWriter writes a header of the stanzas, under the file key's MAC, and returns the writer
// of the payload that follows it.
func newFileWriter(dst io.Writer, fileKey []byte, stanzas []*stanza) (io.WriteCloser, error) {
	headerBytes, err := marshalHeader(&header{stanzas: stanzas}, fileKey)
	if err != nil {
		return nil, fmt.Errorf("marshal header: %w", err)
	}
	if _, err := dst.Write(headerBytes); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("write (header): %w", err))
	}

	writer, err := newStreamWriter(dst, fileKey)
	if err != nil {
		return nil, fmt.Errorf("new stream writer: %w", err)
	}

	return writer, nil
}

// newRecipientReader reads the header of the encrypted file in src, unwraps its file key with
// unwrap, and returns a reader of the plaintext, released a chunk at a time.
func newRecipientReader(src io.Reader, unwrap func(stanzas []*stanza) ([]byte, error)) (io.Reader, error) {
	buffered := bufio.NewReader(src)
	parsed, err := parseHeader(buffered)
	if err != nil {
		return nil, fmt.Errorf("parse header: %w", err)
	}

	fileKey, err := unwrap(parsed.stanzas)
	if err != nil {
		return nil, fmt.Errorf("unwrap: %w", err)
	}

	reader, err := openPayload(buffered, parsed, fileKey)
	if err != nil {
		return nil, fmt.Errorf("open payload: %w", err)
	}

	return reader, nil
}

// checkScryptAlone refuses a scrypt stanza beside any other, as a recipient's unwrapping does: a
// passphrase is meant to be a file's only key.
func checkScryptAlone(stanzas []*stanza) error {
	for _, s := range stanzas {
		if s.kind == scryptKind && len(stanzas) != 1 {
			return headerError("a scrypt stanza is not alone in the header")
		}
	}

	return nil
}
