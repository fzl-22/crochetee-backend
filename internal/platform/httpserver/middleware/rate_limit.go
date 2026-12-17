package middleware

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
)

type RateLimitConfig struct {
	// AuthenticatedLimit is the max requests per Window per authenticated user ID.
	AuthenticatedLimit int
	// UnauthenticatedLimit is the max requests per Window per client IP when unauthenticated.
	UnauthenticatedLimit int
	// Window is the sliding/fixed window duration.
	Window time.Duration
	// Now allows deterministic time injection in unit tests.
	Now func() time.Time
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

// RateLimiter enforces in-memory per-user-ID (authenticated) and per-IP (unauthenticated) limits.
type RateLimiter struct {
	mu                   sync.Mutex
	buckets              map[string]*rateBucket
	authenticatedLimit   int
	unauthenticatedLimit int
	window               time.Duration
	now                  func() time.Time
}

func NewRateLimiter(cfg RateLimitConfig) *RateLimiter {
	authLimit := cfg.AuthenticatedLimit
	if authLimit <= 0 {
		authLimit = 120
	}
	unauthLimit := cfg.UnauthenticatedLimit
	if unauthLimit <= 0 {
		unauthLimit = 20
	}
	window := cfg.Window
	if window <= 0 {
		window = time.Minute
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &RateLimiter{
		buckets:              make(map[string]*rateBucket),
		authenticatedLimit:   authLimit,
		unauthenticatedLimit: unauthLimit,
		window:               window,
		now:                  nowFn,
	}
}

// Allow checks and consumes 1 token for the given key and limit.
func (rl *RateLimiter) Allow(key string, limit int) (allowed bool, remaining int, retryAfterSec int, resetAt time.Time) {
	now := rl.now().UTC()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Opportunistic cleanup if map grows large
	if len(rl.buckets) > 4096 {
		for k, b := range rl.buckets {
			if !b.resetAt.After(now) {
				delete(rl.buckets, k)
			}
		}
	}

	b, ok := rl.buckets[key]
	if !ok || !b.resetAt.After(now) {
		b = &rateBucket{
			count:   0,
			resetAt: now.Add(rl.window),
		}
		rl.buckets[key] = b
	}

	if b.count >= limit {
		waitSec := int(math.Ceil(b.resetAt.Sub(now).Seconds()))
		if waitSec < 1 {
			waitSec = 1
		}
		return false, 0, waitSec, b.resetAt
	}

	b.count++
	rem := limit - b.count
	if rem < 0 {
		rem = 0
	}
	return true, rem, 0, b.resetAt
}

// Middleware rate-limits by authenticated user ID when present on context,
// or by client IP when unauthenticated.
func (rl *RateLimiter) Middleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		if IsProbePath(c.Path()) {
			return c.Next()
		}

		key := "ip:" + c.IP()
		limit := rl.unauthenticatedLimit

		if userID, ok := CurrentUserID(c); ok && userID != uuid.Nil {
			key = "user:" + userID.String()
			limit = rl.authenticatedLimit
		}

		allowed, remaining, retryAfter, resetAt := rl.Allow(key, limit)
		c.Set("X-RateLimit-Limit", fmt.Sprintf("%d", limit))
		c.Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
		c.Set("X-RateLimit-Reset", fmt.Sprintf("%d", resetAt.Unix()))

		if !allowed {
			c.Set(fiber.HeaderRetryAfter, fmt.Sprintf("%d", retryAfter))
			return HTTPErrorWithCode(
				c,
				fiber.StatusTooManyRequests,
				ErrCodeRateLimitExceeded,
				errors.New("too many requests, please try again later"),
				fiber.Map{"retry_after": retryAfter},
			)
		}

		return c.Next()
	}
}
