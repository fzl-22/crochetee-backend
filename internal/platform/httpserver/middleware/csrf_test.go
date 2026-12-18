package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestOriginCSRFGuard(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: GlobalErrorHandler})
	app.Use(RequestID())
	app.Use(OriginCSRFGuard([]string{"https://crochetee.ahmadfaisal.dev", "http://localhost:5173"}))
	app.Get("/api/ping", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
	app.Post("/api/mutate", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	// Safe GET allowed even with external Origin/Sec-Fetch-Site
	getReq := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	getReq.Header.Set("Origin", "https://evil.example")
	getReq.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, err := app.Test(getReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET expected 200, got status=%v err=%v", resp.StatusCode, err)
	}

	// Disallowed Origin on POST blocked with 403
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	badOriginReq.Header.Set("Origin", "https://evil.example")
	if resp, err := app.Test(badOriginReq); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed Origin expected 403, got status=%v err=%v", resp.StatusCode, err)
	}

	// Null Origin (e.g. sandboxed iframe) on POST blocked with 403
	nullOriginReq := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	nullOriginReq.Header.Set("Origin", "null")
	if resp, err := app.Test(nullOriginReq); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("null Origin expected 403, got status=%v err=%v", resp.StatusCode, err)
	}

	// Cross-site Sec-Fetch-Site on POST blocked with 403
	crossSiteReq := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	crossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, err := app.Test(crossSiteReq); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site expected 403, got status=%v err=%v", resp.StatusCode, err)
	}

	// Same-site allowed origin succeeds
	okReq := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	okReq.Header.Set("Origin", "https://crochetee.ahmadfaisal.dev")
	okReq.Header.Set("Sec-Fetch-Site", "same-site")
	if resp, err := app.Test(okReq); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed Origin + same-site expected 200, got status=%v err=%v", resp.StatusCode, err)
	}
}
