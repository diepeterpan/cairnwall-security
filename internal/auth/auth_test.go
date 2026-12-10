package auth_test

import (
	"testing"

	"github.com/diepeterpan/cairnwall/internal/auth"
)

func TestPasswordAndRecoveryCodes(t *testing.T) {
	hash, err := auth.HashPassword("cairnwall-secure-123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := auth.VerifyPassword("cairnwall-secure-123", hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword expected true, got ok=%v err=%v", ok, err)
	}
	ok, _ = auth.VerifyPassword("wrong-password", hash)
	if ok {
		t.Fatal("VerifyPassword expected false for wrong password")
	}

	codes, hashedJSON, err := auth.GenerateRecoveryCodes(6)
	if err != nil || len(codes) != 6 {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	used, updatedJSON, err := auth.ConsumeRecoveryCode(codes[0], hashedJSON)
	if err != nil || !used {
		t.Fatalf("ConsumeRecoveryCode first use failed: used=%v err=%v", used, err)
	}
	usedAgain, _, err := auth.ConsumeRecoveryCode(codes[0], updatedJSON)
	if err != nil || usedAgain {
		t.Fatalf("ConsumeRecoveryCode replay should fail: used=%v err=%v", usedAgain, err)
	}
}
