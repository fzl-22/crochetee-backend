package middleware

import (
	"strings"

	"github.com/gofiber/fiber/v3"
)

// SecurityHeaders attaches baseline HTTP security headers (nosniff, frame/referrer
// protections, and HSTS when enabled or over HTTPS) to backend responses.
func SecurityHeaders(enableHSTS bool) fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if enableHSTS || strings.EqualFold(c.Protocol(), "https") {
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		return c.Next()
	}
}
