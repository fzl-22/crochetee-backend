package domain

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"crochetee/backend/internal/pkg/audit"
)

var (
	ErrNotFound      = errors.New("user not found")
	ErrUnauthorized  = errors.New("unauthorized")
	ErrConflict      = errors.New("username or email already exists")
	ErrInvalidInput  = errors.New("invalid input")
	ErrInvalidToken  = errors.New("invalid or expired token")
	ErrEmailNotFound = errors.New("email not found")
)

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
	audit.Fields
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

type UserRepository interface {
	GetByUsername(ctx context.Context, username string) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	Create(ctx context.Context, user *User) error
	MarkEmailVerified(ctx context.Context, userID uuid.UUID, verifiedAt time.Time) error
	UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error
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
	AccessToken  string
	RefreshToken string
	JTI          string
	ExpiresIn    int64
	User         *User
}

type RefreshTokenRepository interface {
	CreateRefreshToken(ctx context.Context, token *RefreshToken) error
	FindRefreshTokenByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenID uuid.UUID, revokedAt time.Time) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error
	RevokeJTI(ctx context.Context, jti uuid.UUID, userID uuid.UUID, expiresAt time.Time) error
	IsJTIRevoked(ctx context.Context, jti uuid.UUID) (bool, error)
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
