package crypto_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/crypto"
)

func TestCipherRoundTripAndKeyfile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")

	c1, err := crypto.LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey create: %v", err)
	}

	secret := []byte("super-secret-agent-token")
	enc, err := c1.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(enc, secret) {
		t.Fatal("ciphertext must differ from plaintext")
	}

	// Reload from persisted keyfile.
	c2, err := crypto.LoadOrCreateMasterKey("", keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey reload: %v", err)
	}
	dec, err := c2.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(dec, secret) {
		t.Fatalf("got %q, want %q", dec, secret)
	}
}
