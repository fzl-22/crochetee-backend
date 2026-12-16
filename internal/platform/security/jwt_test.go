package security

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJWTManagerIssueAndParse(t *testing.T) {
	mgr := NewJWTManager("test-secret", 15*time.Minute)
	userID := uuid.New()
	now := time.Now().UTC()

	token1, jti1, exp1, err := mgr.IssueAccessToken(userID, "bunny", true, now)
	if err != nil {
		t.Fatalf("IssueAccessToken failed: %v", err)
	}
	token2, jti2, _, err := mgr.IssueAccessToken(userID, "bunny", true, now)
	if err != nil {
		t.Fatalf("second IssueAccessToken failed: %v", err)
	}
	if jti1 == "" || jti2 == "" || jti1 == jti2 {
		t.Fatalf("expected unique non-empty jtis, got %q and %q", jti1, jti2)
	}
	if token1 == token2 {
		t.Fatal("expected distinct tokens due to unique jti")
	}

	claims, err := mgr.ParseAccessToken(token1, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ParseAccessToken failed: %v", err)
	}
	if claims.Sub != userID.String() || claims.JTI != jti1 || !claims.EmailVerified {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Expired token rejected
	if _, err := mgr.ParseAccessToken(token1, exp1.Add(time.Second)); err == nil {
		t.Fatal("expected error for expired token")
	}

	// Tampered token rejected
	if _, err := mgr.ParseAccessToken(token1+"x", now); err == nil {
		t.Fatal("expected error for tampered token")
	}
}
