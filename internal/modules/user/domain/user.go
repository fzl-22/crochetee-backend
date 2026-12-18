package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"crochetee/backend/internal/pkg/audit"
)

const (
	CurrentEULAVersion       = "1.0.1"
	CurrentEULAEffectiveDate = "2026-12-17"
)

var (
	ErrNotFound            = errors.New("user not found")
	ErrEULANotFound        = errors.New("eula version not found")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrConflict            = errors.New("username or email already exists")
	ErrInvalidInput        = errors.New("invalid input")
	ErrInvalidToken        = errors.New("invalid or expired token")
	ErrEmailNotFound       = errors.New("email not found")
	ErrEULARequired        = errors.New("you must accept the current EULA to register")
	ErrEULAVersionMismatch = errors.New("EULA version is outdated; please review and accept the latest EULA")
	ErrTooManyAttempts     = errors.New("too many failed login attempts; please try again later")
)

type EULADocument struct {
	Version       string    `json:"version"`
	Title         string    `json:"title"`
	EffectiveDate string    `json:"effectiveDate"`
	Content       string    `json:"content"`
	ContentSHA256 string    `json:"contentSha256"`
	IsActive      bool      `json:"isActive"`
	CreatedAt     time.Time `json:"createdAt,omitempty"`
}

type EULADiffLine struct {
	Type string `json:"type"` // "same" | "added" | "removed"
	Text string `json:"text"`
}

type EULAComparison struct {
	FromVersion string         `json:"fromVersion"`
	ToVersion   string         `json:"toVersion"`
	FromTitle   string         `json:"fromTitle"`
	ToTitle     string         `json:"toTitle"`
	Changes     []EULADiffLine `json:"changes"`
}

func GetCurrentEULA() EULADocument {
	content := `END-USER LICENSE AGREEMENT (EULA) — Crochetee (Version 1.0.1)

1. PERSONAL PROJECT NOTICE
Crochetee is an independent personal and experimental software project provided for personal, creative, and non-commercial use. It is not an enterprise or guaranteed commercial service.

2. LICENSE GRANT
Subject to your acceptance of and compliance with this Agreement, you are granted a limited, non-exclusive, non-transferable, revocable license to access and use Crochetee for creating and viewing crochet patterns.

3. NO WARRANTY ("AS IS")
THE SERVICE IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AVAILABILITY, OR NON-INFRINGEMENT.

4. NO RESPONSIBILITY FOR DATA OR DATA LOSS
THE OPERATOR MAKES NO GUARANTEE REGARDING DATA PERSISTENCE, SECURITY, BACKUPS, OR UPTIME. WE ARE NOT RESPONSIBLE OR LIABLE FOR ANY LOSS, CORRUPTION, UNAUTHORIZED ACCESS, OR DELETION OF YOUR ACCOUNT, PATTERNS, OR SAVED DATA. YOU ARE SOLELY RESPONSIBLE FOR MAINTAINING YOUR OWN BACKUPS OF ANY PATTERNS OR INFORMATION YOU STORE ON THIS SERVICE.

5. LIMITATION OF LIABILITY
TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL THE AUTHOR OR OPERATOR OF Crochetee BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES ARISING OUT OF OR RELATED TO YOUR USE OF, OR INABILITY TO USE, THE SERVICE.

6. MODIFICATION & TERMINATION
The operator may modify, suspend, or discontinue the service, or delete stored data, at any time without notice or liability.

7. UPDATES TO THIS EULA
This EULA may be updated from time to time under a new version number. Continued use of account features after an update may require accepting the latest version.`

	sum := sha256.Sum256([]byte(content))
	return EULADocument{
		Version:       CurrentEULAVersion,
		Title:         "Crochetee End-User License Agreement (EULA)",
		EffectiveDate: CurrentEULAEffectiveDate,
		Content:       content,
		ContentSHA256: hex.EncodeToString(sum[:]),
		IsActive:      true,
	}
}

// ComputeEULADiff produces a deterministic line-by-line LCS diff between two EULA versions.
func ComputeEULADiff(fromDoc, toDoc EULADocument) EULAComparison {
	a := strings.Split(strings.ReplaceAll(fromDoc.Content, "\r\n", "\n"), "\n")
	b := strings.Split(strings.ReplaceAll(toDoc.Content, "\r\n", "\n"), "\n")

	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	changes := make([]EULADiffLine, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			changes = append(changes, EULADiffLine{Type: "same", Text: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			changes = append(changes, EULADiffLine{Type: "removed", Text: a[i]})
			i++
		} else {
			changes = append(changes, EULADiffLine{Type: "added", Text: b[j]})
			j++
		}
	}
	for i < n {
		changes = append(changes, EULADiffLine{Type: "removed", Text: a[i]})
		i++
	}
	for j < m {
		changes = append(changes, EULADiffLine{Type: "added", Text: b[j]})
		j++
	}

	return EULAComparison{
		FromVersion: fromDoc.Version,
		ToVersion:   toDoc.Version,
		FromTitle:   fromDoc.Title,
		ToTitle:     toDoc.Title,
		Changes:     changes,
	}
}

type TokenPurpose string

const (
	TokenPurposeEmailVerify   TokenPurpose = "email_verify"
	TokenPurposePasswordReset TokenPurpose = "password_reset"
)

type User struct {
	ID              uuid.UUID
	Username        string
	Email           string
	PasswordHash    string
	EmailVerified   bool
	EmailVerifiedAt *time.Time
	EULAVersion     string
	EULAAcceptedAt  *time.Time
	audit.Fields
}

type UserEULAAcceptance struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	EULAVersion string
	AcceptedAt  time.Time
	IPAddress   string
	UserAgent   string
}

type UserToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash string
	Purpose   TokenPurpose
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

type RefreshToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash string
	AccessJTI uuid.UUID
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type TokenPair struct {
	AccessToken       string
	RefreshToken      string
	JTI               string
	ExpiresIn         int64
	ActiveEULAVersion string
	User              *User
}

type RefreshTokenRepository interface {
	CreateRefreshToken(ctx context.Context, token *RefreshToken) error
	FindRefreshTokenByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenID uuid.UUID, revokedAt time.Time) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error
	RevokeJTI(ctx context.Context, jti uuid.UUID, userID uuid.UUID, expiresAt time.Time) error
	IsJTIRevoked(ctx context.Context, jti uuid.UUID) (bool, error)
}

type UserRepository interface {
	GetByUsername(ctx context.Context, username string) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	Create(ctx context.Context, user *User) error
	MarkEmailVerified(ctx context.Context, userID uuid.UUID, verifiedAt time.Time) error
	UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error
}

type EULARepository interface {
	GetActiveEULA(ctx context.Context) (*EULADocument, error)
	GetEULAByVersion(ctx context.Context, version string) (*EULADocument, error)
	ListEULAVersions(ctx context.Context) ([]EULADocument, error)
	RecordEULAAcceptance(ctx context.Context, acceptance *UserEULAAcceptance) error
	UpdateUserEULA(ctx context.Context, userID uuid.UUID, version string, acceptedAt time.Time) error
}

type UserTokenRepository interface {
	CreateToken(ctx context.Context, token *UserToken) error
	FindValidToken(ctx context.Context, tokenHash string, purpose TokenPurpose, now time.Time) (*UserToken, error)
	MarkTokenUsed(ctx context.Context, tokenID uuid.UUID, usedAt time.Time) error
}

type EmailSender interface {
	SendVerificationEmail(ctx context.Context, toEmail, username, token string) error
	SendPasswordResetEmail(ctx context.Context, toEmail, username, token string) error
}

type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Compare(ctx context.Context, password, encodedHash string) (bool, error)
}
