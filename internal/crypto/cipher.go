package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Cipher provides AES-256-GCM encryption for sensitive database columns.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipherFromKey constructs a Cipher from a 32-byte key.
func NewCipherFromKey(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// LoadOrCreateMasterKey loads a 32-byte hex master key from envKey (if non-empty)
// or from keyPath, generating and persisting a new 0600 keyfile if none exists.
func LoadOrCreateMasterKey(envKey, keyPath string) (*Cipher, error) {
	if raw := strings.TrimSpace(envKey); raw != "" {
		decoded, err := hex.DecodeString(raw)
		if err == nil && len(decoded) == 32 {
			return NewCipherFromKey(decoded)
		}
		// Allow passphrase-style env key by deriving 32 bytes via SHA-256.
		sum := sha256.Sum256([]byte(raw))
		return NewCipherFromKey(sum[:])
	}

	if data, err := os.ReadFile(keyPath); err == nil {
		decoded, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("invalid master keyfile %s: %w", keyPath, err)
		}
		return NewCipherFromKey(decoded)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read master keyfile %s: %w", keyPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write master keyfile %s: %w", keyPath, err)
	}
	return NewCipherFromKey(key)
}

// Encrypt encrypts plaintext with a random nonce prepended to the ciphertext.
func (c *Cipher) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt decrypts nonce-prefixed ciphertext produced by Encrypt.
func (c *Cipher) Decrypt(ciphertext []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	return c.aead.Open(nil, nonce, body, nil)
}

// RandomTokenHex generates n random bytes encoded as hex.
func RandomTokenHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// HashToken returns a SHA-256 hex digest of a bearer/session token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
