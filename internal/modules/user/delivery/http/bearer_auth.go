package http

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
)

// BearerAuth validates Authorization: Bearer <jwt> tokens (including jti revocation)
// and applies per-user rate limiting when a RateLimiter is provided.
func BearerAuth(accountUC usecase.AccountUsecase, rateLimiters ...*middleware.RateLimiter) fiber.Handler {
	var limiter *middleware.RateLimiter
	if len(rateLimiters) > 0 {
		limiter = rateLimiters[0]
	}

	return func(c fiber.Ctx) error {
		if accountUC == nil {
			return middleware.HTTPError(c, fiber.StatusUnauthorized, domain.ErrUnauthorized)
		}

		bearerToken, ok := parseBearerAuth(c.Get(fiber.HeaderAuthorization))
		if !ok {
			return middleware.HTTPError(c, fiber.StatusUnauthorized, domain.ErrUnauthorized)
		}

		claims, err := accountUC.ValidateAccessToken(c.Context(), bearerToken)
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				return middleware.HTTPError(c, fiber.StatusUnauthorized, domain.ErrUnauthorized)
			}
			return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
		}

		userID, err := uuid.Parse(claims.Sub)
		if err != nil {
			return middleware.HTTPError(c, fiber.StatusUnauthorized, domain.ErrUnauthorized)
		}

		middleware.SetCurrentUser(c, userID, claims.Username)
		middleware.SetCurrentUserVerified(c, claims.EmailVerified)
		middleware.SetCurrentTokenMeta(c, claims.JTI, claims.ExpiresAt)

		if limiter != nil {
			return limiter.Middleware()(c)
		}
		return c.Next()
	}
}

// RequireVerifiedEmail gates full-access endpoints so unverified accounts
// receive a clear 403 limited-feature response after login.
func RequireVerifiedEmail() fiber.Handler {
	return func(c fiber.Ctx) error {
		if !middleware.IsCurrentUserVerified(c) {
			return middleware.HTTPErrorWithCode(
				c,
				fiber.StatusForbidden,
				middleware.ErrCodeEmailNotVerified,
				errors.New("please verify your email address to unlock this feature"),
				fiber.Map{"limited": true},
			)
		}
		return c.Next()
	}
}

func parseBearerAuth(auth string) (string, bool) {
	const prefix = "Bearer "
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(auth[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}
