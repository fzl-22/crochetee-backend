package middleware

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
)

// OriginCSRFGuard rejects cross-site state-changing browser requests based on
// Origin and Sec-Fetch-Site headers as defense-in-depth alongside SameSite=Strict cookies.
func OriginCSRFGuard(allowedOrigins []string) fiber.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
		if norm != "" && norm != "*" {
			allowed[norm] = struct{}{}
		}
	}

	return func(c fiber.Ctx) error {
		switch c.Method() {
		case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions, fiber.MethodTrace:
			return c.Next()
		}

		if secFetchSite := strings.ToLower(strings.TrimSpace(c.Get("Sec-Fetch-Site"))); secFetchSite != "" {
			if secFetchSite != "same-origin" && secFetchSite != "same-site" && secFetchSite != "none" {
				return HTTPErrorWithCode(
					c,
					fiber.StatusForbidden,
					ErrCodeForbidden,
					errors.New("cross-site request blocked"),
					nil,
				)
			}
		}

		if origin := strings.ToLower(strings.TrimRight(strings.TrimSpace(c.Get("Origin")), "/")); origin != "" {
			if _, ok := allowed[origin]; !ok {
				return HTTPErrorWithCode(
					c,
					fiber.StatusForbidden,
					ErrCodeForbidden,
					errors.New("request origin not allowed"),
					nil,
				)
			}
		}

		return c.Next()
	}
}
