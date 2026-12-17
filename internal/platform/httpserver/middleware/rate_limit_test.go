package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
)

func TestRateLimiterPerIPAndPerUser(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	limiter := NewRateLimiter(RateLimitConfig{
		AuthenticatedLimit:   3,
		UnauthenticatedLimit: 2,
		Window:               time.Minute,
		Now:                  func() time.Time { return now },
	})

	app := fiber.New()
	app.Get("/healthz", limiter.Middleware(), func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})
	app.Post("/api/login", limiter.Middleware(), func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})
	app.Get("/api/projects", func(c fiber.Ctx) error {
		if rawID := c.Get("X-Test-User"); rawID != "" {
			uid, _ := uuid.Parse(rawID)
			SetCurrentUser(c, uid, "tester")
		}
		return c.Next()
	}, limiter.Middleware(), func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})

	// 1. Unauthenticated /api/login: 2 allowed per IP, 3rd -> 429
	for i := 0; i < 2; i++ {
		resp, err := app.Test(httptest.NewRequest(http.MethodPost, "/api/login", nil))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("unauth req %d status=%v err=%v", i+1, resp.StatusCode, err)
		}
	}
	resp, _ := app.Test(httptest.NewRequest(http.MethodPost, "/api/login", nil))
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd unauthenticated request, got %d", resp.StatusCode)
	}
	if resp.Header.Get(fiber.HeaderRetryAfter) == "" {
		t.Error("expected Retry-After header on 429 response")
	}
	var rateEnv APIResponse
	if err := json.NewDecoder(resp.Body).Decode(&rateEnv); err != nil {
		t.Fatalf("expected JSON 429 envelope: %v", err)
	}
	if rateEnv.Status || rateEnv.ErrorCode != ErrCodeRateLimitExceeded {
		t.Fatalf("unexpected 429 envelope: %+v", rateEnv)
	}

	// 2. Probe path /healthz is never rate limited
	for i := 0; i < 5; i++ {
		r, _ := app.Test(httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected /healthz 200, got %d", r.StatusCode)
		}
	}

	// 3. Authenticated /api/projects: 3 allowed for userA, 4th -> 429; userB on same IP still gets 200
	userA := uuid.NewString()
	userB := uuid.NewString()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
		req.Header.Set("X-Test-User", userA)
		r, _ := app.Test(req)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("userA req %d expected 200, got %d", i+1, r.StatusCode)
		}
	}

	reqA4 := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	reqA4.Header.Set("X-Test-User", userA)
	rA4, _ := app.Test(reqA4)
	if rA4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for userA 4th request, got %d", rA4.StatusCode)
	}

	reqB1 := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	reqB1.Header.Set("X-Test-User", userB)
	rB1, _ := app.Test(reqB1)
	if rB1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for userB on same IP, got %d", rB1.StatusCode)
	}

	// 4. Advance clock past window -> userA bucket resets
	now = now.Add(61 * time.Second)
	reqA5 := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	reqA5.Header.Set("X-Test-User", userA)
	rA5, _ := app.Test(reqA5)
	if rA5.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for userA after window reset, got %d", rA5.StatusCode)
	}
}
