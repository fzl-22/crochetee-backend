package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestSecurityHeaders(t *testing.T) {
	// Without HSTS enabled (e.g. HTTP local dev)
	devApp := fiber.New()
	devApp.Use(SecurityHeaders(false))
	devApp.Get("/api/ping", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	resp, err := devApp.Test(httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("dev GET /api/ping status=%v err=%v", resp.StatusCode, err)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("expected empty Strict-Transport-Security over HTTP when enableHSTS=false, got %q", got)
	}

	// With HSTS enabled (production / staging)
	prodApp := fiber.New()
	prodApp.Use(SecurityHeaders(true))
	prodApp.Get("/api/ping", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	resp2, err := prodApp.Test(httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("prod GET /api/ping status=%v err=%v", resp2.StatusCode, err)
	}
	if got := resp2.Header.Get("Strict-Transport-Security"); got == "" {
		t.Fatal("expected Strict-Transport-Security header when enableHSTS=true")
	}
	if got := resp2.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}
