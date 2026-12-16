package security

import (
	"context"
	"errors"

	pkgerr "github.com/pkg/errors"
	"golang.org/x/crypto/bcrypt"

	"crochetee/backend/internal/platform/observability"
)

type BcryptHasher struct{}

func NewBcryptHasher() *BcryptHasher {
	return &BcryptHasher{}
}

func (h *BcryptHasher) Hash(ctx context.Context, password string) (string, error) {
	_, span := observability.StartSpan(ctx, "auth.hash_password")
	defer span.End()

	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", pkgerr.WithStack(err)
	}
	return string(hashed), nil
}

func (h *BcryptHasher) Compare(ctx context.Context, password, encodedHash string) (bool, error) {
	_, span := observability.StartSpan(ctx, "auth.validate_password")
	defer span.End()

	err := bcrypt.CompareHashAndPassword([]byte(encodedHash), []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return false, nil
	}
	if err != nil {
		return false, pkgerr.WithStack(err)
	}
	return true, nil
}
