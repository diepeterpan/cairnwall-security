package auth

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/pquerna/otp/totp"
)

// GenerateTOTP creates a new TOTP secret and otpauth:// URL for a user.
func GenerateTOTP(username string) (secret string, otpauthURL string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Cairnwall",
		AccountName: username,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// ValidateTOTP verifies a 6-digit TOTP code against a secret.
func ValidateTOTP(code, secret string) bool {
	return totp.Validate(strings.TrimSpace(code), secret)
}

// GenerateRecoveryCodes generates n human-readable single-use recovery codes
// and returns both the plaintext codes (to show once) and their JSON-encoded SHA-256 hashes.
func GenerateRecoveryCodes(n int) (plain []string, hashedJSON string, err error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	plain = make([]string, 0, n)
	hashes := make([]string, 0, n)
	buf := make([]byte, 8)
	for i := 0; i < n; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil, "", err
		}
		var sb strings.Builder
		for j, b := range buf {
			if j == 4 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(b)%len(alphabet)])
		}
		code := sb.String()
		plain = append(plain, code)
		hashes = append(hashes, crypto.HashToken(strings.ToUpper(code)))
	}
	raw, err := json.Marshal(hashes)
	if err != nil {
		return nil, "", fmt.Errorf("marshal recovery hashes: %w", err)
	}
	return plain, string(raw), nil
}

// ConsumeRecoveryCode checks whether code matches an unused hash, returning
// (true, updatedHashedJSON) with that code removed if valid.
func ConsumeRecoveryCode(code, hashedJSON string) (bool, string, error) {
	if strings.TrimSpace(hashedJSON) == "" {
		return false, hashedJSON, nil
	}
	var hashes []string
	if err := json.Unmarshal([]byte(hashedJSON), &hashes); err != nil {
		return false, hashedJSON, err
	}
	target := crypto.HashToken(strings.ToUpper(strings.TrimSpace(code)))
	remaining := make([]string, 0, len(hashes))
	matched := false
	for _, h := range hashes {
		if !matched && h == target {
			matched = true
			continue
		}
		remaining = append(remaining, h)
	}
	if !matched {
		return false, hashedJSON, nil
	}
	raw, err := json.Marshal(remaining)
	if err != nil {
		return false, hashedJSON, err
	}
	return true, string(raw), nil
}
