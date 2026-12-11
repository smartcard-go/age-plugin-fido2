package identity_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"filippo.io/age/tag"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
)

func TestIdentityRoundTripAndOfflineTagFilter(t *testing.T) {
	var salt, secret, otherSecret [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(otherSecret[:]); err != nil {
		t.Fatal(err)
	}

	rec, pubHash, err := identity.RecipientFromSecret(secret[:], salt)
	if err != nil {
		t.Fatalf("RecipientFromSecret: %v", err)
	}
	if !strings.HasPrefix(rec.String(), "age1tagpq1") {
		t.Fatalf("recipient %q missing age1tagpq1 prefix", rec.String())
	}

	id := &identity.Identity{
		RequireUV:    true,
		Discoverable: false,
		Salt:         salt,
		PubKeyHash:   pubHash,
		RPID:         identity.DefaultRPID,
		CredID:       []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}

	encoded := id.String()
	if !strings.HasPrefix(encoded, "AGE-PLUGIN-FIDO2-1") {
		t.Fatalf("encoded identity %q missing AGE-PLUGIN-FIDO2-1 prefix", encoded)
	}
	parsed, err := identity.Parse(encoded)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !parsed.RequireUV || parsed.Discoverable || parsed.Salt != salt || parsed.PubKeyHash != pubHash ||
		parsed.RPID != identity.DefaultRPID || !bytes.Equal(parsed.CredID, id.CredID) {
		t.Fatalf("parsed identity mismatch: %+v", parsed)
	}

	// Encrypt plaintext with stock filippo.io/age to rec (no plugin involved).
	const plaintext = "quantum-resistant fido2 secret payload"
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, rec)
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := io.WriteString(w, plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Other identity whose tag does NOT match MUST NOT invoke hardware derive.
	otherRec, otherHash, err := identity.RecipientFromSecret(otherSecret[:], salt)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherRec
	otherID := &identity.Identity{
		Salt:       salt,
		PubKeyHash: otherHash,
		RPID:       identity.DefaultRPID,
		CredID:     []byte{9, 9, 9},
	}
	var calls atomic.Int32
	_, err = age.Decrypt(bytes.NewReader(ct.Bytes()), otherID.Unwrapper(func(*identity.Identity) ([]byte, error) {
		calls.Add(1)
		return append([]byte(nil), otherSecret[:]...), nil
	}))
	if err == nil {
		t.Fatal("expected decryption with non-matching identity to fail")
	}
	if calls.Load() != 0 {
		t.Fatalf("derive called %d times for non-matching tag, want 0 (no hardware touch)", calls.Load())
	}

	// Matching identity invokes derive once and recovers plaintext.
	r, err := age.Decrypt(bytes.NewReader(ct.Bytes()), parsed.Unwrapper(func(got *identity.Identity) ([]byte, error) {
		calls.Add(1)
		if !bytes.Equal(got.CredID, id.CredID) {
			t.Fatalf("unexpected CredID passed to derive")
		}
		return append([]byte(nil), secret[:]...), nil
	}))
	if err != nil {
		t.Fatalf("age.Decrypt: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("derive called %d times, want 1", calls.Load())
	}
	gotPlain, err := io.ReadAll(r)
	if err != nil || string(gotPlain) != plaintext {
		t.Fatalf("decrypted = (%q, %v), want %q", gotPlain, err, plaintext)
	}

	// Verify stock tag.ParseHybridRecipient parses the emitted recipient string.
	if _, err := tag.ParseHybridRecipient(rec.String()); err != nil {
		t.Fatalf("tag.ParseHybridRecipient: %v", err)
	}
}
