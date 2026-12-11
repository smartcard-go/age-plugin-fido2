// Package identity defines the age-plugin-fido2 identity format and
// post-quantum hybrid key derivation (ML-KEM-768 + P-256) from FIDO2
// hmac-secret outputs.
package identity

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"filippo.io/hpke"
)

const (
	// Name is the age plugin name embedded in AGE-PLUGIN-FIDO2-1... identities.
	Name = "fido2"

	// DefaultRPID is the default WebAuthn Relying Party ID used during key generation.
	DefaultRPID = "age-plugin-fido2"

	// StanzaType is the age recipient stanza type emitted by filippo.io/age/tag
	// for hybrid ML-KEM-768 + P-256 recipients.
	StanzaType = "mlkem768p256tagv2"

	// HPKELabel is the HPKE info domain separation string for mlkem768p256tagv2.
	HPKELabel = "age-encryption.org/mlkem768p256tagv2"

	// HKDFInfo separates age-plugin-fido2 key derivation from raw hmac-secret outputs.
	HKDFInfo = "age-plugin-fido2/mlkem768p256/v1"

	identityVersion = 1

	flagRequireUV    = 0x01
	flagDiscoverable = 0x02

	minBinaryLen = 1 + 1 + 32 + 32 + 2 + 2
	encSize      = mlkem.CiphertextSize768 + 65
)

// Identity binds a FIDO2 credential (RP ID + credential ID + PRF salt) to a
// post-quantum hybrid age1tagpq1... recipient via its public key SHA-256 hash.
//
// Storing PubKeyHash allows Unwrap to verify the 4-byte mlkem768p256tagv2 stanza
// tag completely offline before asking the user to touch any hardware token.
type Identity struct {
	RequireUV    bool
	Discoverable bool
	Salt         [32]byte
	PubKeyHash   [32]byte
	RPID         string
	CredID       []byte
}

// String encodes id in Bech32 uppercase form: AGE-PLUGIN-FIDO2-1...
func (id *Identity) String() string {
	b, err := id.MarshalBinary()
	if err != nil {
		return ""
	}
	return plugin.EncodeIdentity(Name, b)
}

// Parse decodes an AGE-PLUGIN-FIDO2-1... string into an [Identity].
func Parse(s string) (*Identity, error) {
	name, data, err := plugin.ParseIdentity(s)
	if err != nil {
		return nil, fmt.Errorf("malformed fido2 identity: %w", err)
	}
	if name != Name {
		return nil, fmt.Errorf("unexpected plugin identity name %q, want %q", name, Name)
	}
	var id Identity
	if err := id.UnmarshalBinary(data); err != nil {
		return nil, fmt.Errorf("malformed fido2 identity payload: %w", err)
	}
	return &id, nil
}

// MarshalBinary serializes id into the compact binary plugin identity payload.
func (id *Identity) MarshalBinary() ([]byte, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	if len(id.RPID) == 0 || len(id.RPID) > 0xFFFF {
		return nil, fmt.Errorf("invalid RP ID length %d", len(id.RPID))
	}
	if len(id.CredID) == 0 || len(id.CredID) > 0xFFFF {
		return nil, fmt.Errorf("invalid credential ID length %d", len(id.CredID))
	}
	var flags byte
	if id.RequireUV {
		flags |= flagRequireUV
	}
	if id.Discoverable {
		flags |= flagDiscoverable
	}

	out := make([]byte, 0, minBinaryLen+len(id.RPID)+len(id.CredID))
	out = append(out, identityVersion, flags)
	out = append(out, id.Salt[:]...)
	out = append(out, id.PubKeyHash[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(id.RPID)))
	out = append(out, id.RPID...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(id.CredID)))
	out = append(out, id.CredID...)
	return out, nil
}

// UnmarshalBinary parses a binary plugin identity payload into id.
func (id *Identity) UnmarshalBinary(data []byte) error {
	if len(data) < minBinaryLen {
		return errors.New("payload too short")
	}
	if data[0] != identityVersion {
		return fmt.Errorf("unsupported identity version %d", data[0])
	}
	flags := data[1]
	if flags&^(flagRequireUV|flagDiscoverable) != 0 {
		return fmt.Errorf("unsupported identity flags 0x%02x", flags)
	}

	off := 2
	var salt, pubHash [32]byte
	copy(salt[:], data[off:off+32])
	off += 32
	copy(pubHash[:], data[off:off+32])
	off += 32

	rpLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if rpLen == 0 || off+rpLen+2 > len(data) {
		return errors.New("invalid RP ID length")
	}
	rpID := string(data[off : off+rpLen])
	off += rpLen

	credLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if credLen == 0 || off+credLen != len(data) {
		return errors.New("invalid credential ID length")
	}
	credID := slices.Clone(data[off : off+credLen])

	*id = Identity{
		RequireUV:    flags&flagRequireUV != 0,
		Discoverable: flags&flagDiscoverable != 0,
		Salt:         salt,
		PubKeyHash:   pubHash,
		RPID:         rpID,
		CredID:       credID,
	}
	return nil
}

// DeriveKeyPair expands the 32-byte authenticator hmac-secret output and salt
// with HKDF-SHA256 and deterministically derives the ML-KEM-768 + P-256 keypair.
func DeriveKeyPair(secret []byte, salt [32]byte) (hpke.PrivateKey, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("hmac-secret length %d, want 32", len(secret))
	}
	ikm, err := hkdf.Key(sha256.New, secret, salt[:], HKDFInfo, 32)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return hpke.MLKEM768P256().DeriveKeyPair(ikm)
}

// RecipientFromSecret computes the age1tagpq1... recipient and its SHA-256 hash
// from a 32-byte hmac-secret output and salt.
func RecipientFromSecret(secret []byte, salt [32]byte) (*tag.Recipient, [32]byte, error) {
	priv, err := DeriveKeyPair(secret, salt)
	if err != nil {
		return nil, [32]byte{}, err
	}
	rec, err := tag.NewHybridRecipient(priv.PublicKey().Bytes())
	if err != nil {
		return nil, [32]byte{}, err
	}
	pubHash := sha256.Sum256(rec.Bytes())
	return rec, pubHash, nil
}

// MatchesStanza reports whether s is a mlkem768p256tagv2 stanza addressed to id,
// checking canonical unpadded base64 arguments and comparing the 4-byte HKDF tag
// in constant time without calling any hardware authenticator.
func (id *Identity) MatchesStanza(s *age.Stanza) ([]byte, bool) {
	if id == nil || s == nil || s.Type != StanzaType || len(s.Args) != 2 {
		return nil, false
	}
	gotTag, ok := decodeCanonicalBase64(s.Args[0])
	if !ok || len(gotTag) != 4 {
		return nil, false
	}
	enc, ok := decodeCanonicalBase64(s.Args[1])
	if !ok || len(enc) != encSize {
		return nil, false
	}
	ikm := append(slices.Clip(enc), id.PubKeyHash[:]...)
	wantTag, err := hkdf.Extract(sha256.New, ikm, []byte(HPKELabel))
	if err != nil {
		return nil, false
	}
	if subtle.ConstantTimeCompare(gotTag, wantTag[:4]) != 1 {
		return nil, false
	}
	return enc, true
}

func decodeCanonicalBase64(s string) ([]byte, bool) {
	b, err := base64.RawStdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	if base64.RawStdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// Unwrapper returns an [age.Identity] that first matches stanza tags offline
// and only invokes derive (which talks to the FIDO2 authenticator) when at
// least one mlkem768p256tagv2 stanza belongs to id.
func (id *Identity) Unwrapper(derive func(*Identity) ([]byte, error)) age.Identity {
	return unwrapper{id: id, derive: derive}
}

type unwrapper struct {
	id     *Identity
	derive func(*Identity) ([]byte, error)
}

func (u unwrapper) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	type matchedStanza struct {
		stanza *age.Stanza
		enc    []byte
	}
	var matches []matchedStanza
	for _, s := range stanzas {
		if enc, ok := u.id.MatchesStanza(s); ok {
			matches = append(matches, matchedStanza{stanza: s, enc: enc})
		}
	}
	if len(matches) == 0 {
		return nil, age.ErrIncorrectIdentity
	}

	secret, err := u.derive(u.id)
	if err != nil {
		return nil, err
	}
	defer clear(secret)

	priv, err := DeriveKeyPair(secret, u.id.Salt)
	if err != nil {
		return nil, err
	}
	derivedHash := sha256.Sum256(priv.PublicKey().Bytes())
	if subtle.ConstantTimeCompare(derivedHash[:], u.id.PubKeyHash[:]) != 1 {
		return nil, age.ErrIncorrectIdentity
	}

	for _, m := range matches {
		rec, err := hpke.NewRecipient(m.enc, priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(HPKELabel))
		if err != nil {
			continue
		}
		fileKey, err := rec.Open(nil, m.stanza.Body)
		if err == nil && len(fileKey) == 16 {
			return fileKey, nil
		}
	}
	return nil, age.ErrIncorrectIdentity
}
