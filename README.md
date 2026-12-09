# age_go

The [age v1 format](https://c2sp.org/age) in Go, as a streaming writer and reader, to a passphrase, to X25519 recipients or to hybrid post-quantum ones. It covers the specification's two core recipient types, scrypt and X25519, the hybrid ML-KEM-768 + X25519 type, and the binary encoding. It leaves out the tagged recipients, plugins and the ASCII armor. Within that scope the format is the specification's, so the `age` command decrypts what this writes and this decrypts what `age` writes: files encrypted with it do not depend on this code surviving.

## pkg/age

- **Passphrase:** `NewScryptWriter` and `NewScryptReader`. A passphrase-encrypted file has one stanza, and a header that offers anything beside it is refused.
- **X25519:** `NewX25519Writer` encrypts to any number of recipients, and `NewX25519Reader` decrypts with whichever of the identities it is given matches. Keys are written as age writes them:
  - `ParseX25519Recipient` reads `age1…`.
  - `ParseX25519Identity` reads `AGE-SECRET-KEY-1…`.
  - `GenerateX25519Identity` makes one, as `age-keygen` does.
  - `String` writes either back.
- **Hybrid post-quantum:** `NewHybridWriter` and `NewHybridReader`, as for X25519, with `ParseHybridRecipient` (`age1pq1…`), `ParseHybridIdentity` (`AGE-SECRET-KEY-PQ-1…`) and `GenerateHybridIdentity`. The file key is sealed with HPKE under ML-KEM-768 and X25519 together, so a file stays confidential as long as either holds: what is encrypted today cannot be stored now and opened once a quantum computer breaks X25519. This is what `age-keygen` makes by default since age 1.4.
- **Either kind:** `ParseRecipient` reads a recipient of either kind, and `NewWriter` encrypts to `Recipient`s, for a program that takes its recipient from configuration. It refuses hybrid and X25519 recipients together, as `age` does: the file would be no harder to open than its X25519 stanza.
- **One-way encryption:** a program holding only the recipient can encrypt but never decrypt.
- **Errors:** decryption failures fall into the specification's classes, `ErrHeader`, `ErrNoMatch`, `ErrHmac` and `ErrPayload`. Key-parsing failures are `ErrParseError`s.
- **Releasing plaintext:** the readers release it a chunk at a time, each only after the chunk has authenticated.
- **Dependency:** `golang.org/x/crypto`, for ChaCha20-Poly1305 and scrypt. The standard library vendors the same AEAD but does not export it, and an AEAD is the one place where writing it by hand would cost more than the dependency. Everything else is written on the standard library: X25519 (`crypto/ecdh`), the hybrid recipients' HPKE and ML-KEM (`crypto/hpke`, from Go 1.26), the header, its HMAC, HKDF and the STREAM construction.
- **Tests:**
  - The specification's own vectors, in `testdata/cctv`, copied from [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/age/testdata) under 0BSD. 110 of the 147 apply: the rest are armored.
  - Round trips at the chunk boundaries, to one and to several recipients of each kind.
  - A tamper table on a three-chunk file.
  - Cross-tests against the `age` and `age-keygen` commands in both directions, for every kind, skipped where they are not installed (hybrid keys need age 1.3 or later).

## pkg/bech32

Bech32 (BIP 173), the encoding of age's keys: `Encode` and `Decode`. It is the original Bech32 rather than Bech32m, and like age's own it sets no limit on length.
- Mixed case, characters outside the charset, a wrong checksum and non-zero padding are all parse errors.
- Tested with BIP 173's vectors.
