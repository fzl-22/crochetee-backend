package middleware

import (
	"errors"
	"net/http"

	"github.com/gofiber/fiber/v3"

	"crochetee/backend/internal/platform/observability"
)

// Standard global error codes.
const (
	ErrCodeBadRequest          = "BAD_REQUEST"
	ErrCodeValidation          = "VALIDATION_ERROR"
	ErrCodeUnauthorized        = "UNAUTHORIZED"
	ErrCodeInvalidCredentials  = "INVALID_CREDENTIALS"
	ErrCodeInvalidToken        = "INVALID_TOKEN"
	ErrCodeForbidden           = "FORBIDDEN"
	ErrCodeEmailNotVerified    = "EMAIL_NOT_VERIFIED"
	ErrCodeNotFound            = "NOT_FOUND"
	ErrCodeConflict            = "CONFLICT"
	ErrCodeEULARequired        = "EULA_REQUIRED"
	ErrCodeRateLimitExceeded   = "RATE_LIMIT_EXCEEDED"
	ErrCodeInternalServerError = "INTERNAL_SERVER_ERROR"
	ErrCodeNotImplemented      = "NOT_IMPLEMENTED"
)

// APIResponse is the global standard response envelope for all HTTP endpoints.
type APIResponse struct {
	Status    bool   `json:"status"`
	Message   string `json:"message"`
	ErrorCode string `json:"error_code,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Data      any    `json:"data,omitempty"`
}

// FieldError describes a structured request validation failure.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func currentRequestID(c fiber.Ctx) string {
	if rid := observability.RequestIDFromContext(c.Context()); rid != "" {
		return rid
	}
	return c.GetRespHeader(RequestIDHeader)
}

// HTTPSuccess writes a standardized success envelope.
func HTTPSuccess(c fiber.Ctx, status int, message string, data any) error {
	if message == "" {
		message = http.StatusText(status)
	}
	return c.Status(status).JSON(APIResponse{
		Status:    true,
		Message:   message,
		RequestID: currentRequestID(c),
		Data:      data,
	})
}

// HTTPError writes a standardized error envelope, inferring error_code from HTTP status.
func HTTPError(c fiber.Ctx, status int, err error) error {
	return HTTPErrorWithCode(c, status, defaultErrorCodeForStatus(status), err, nil)
}

// HTTPErrorWithCode writes a standardized error envelope with an explicit error_code and optional data.
func HTTPErrorWithCode(c fiber.Ctx, status int, errorCode string, err error, data any) error {
	if logCtx := GetLogContext(c); logCtx != nil {
		logCtx.Error = err
	}

	if status >= fiber.StatusInternalServerError && err != nil {
		observability.RecordError(c.Context(), err)
	}

	if errorCode == "" {
		errorCode = defaultErrorCodeForStatus(status)
	}

	msg := http.StatusText(status)
	if err != nil {
		switch status {
		case fiber.StatusUnauthorized, fiber.StatusForbidden, fiber.StatusInternalServerError:
			// Preserve explicit user-facing message for specific client auth errors, mask raw 500s
			if status != fiber.StatusInternalServerError && (errorCode == ErrCodeEmailNotVerified || errorCode == ErrCodeInvalidCredentials) {
				msg = err.Error()
			} else {
				msg = http.StatusText(status)
			}
		default:
			msg = err.Error()
		}
	}

	return c.Status(status).JSON(APIResponse{
		Status:    false,
		Message:   msg,
		ErrorCode: errorCode,
		RequestID: currentRequestID(c),
		Data:      data,
	})
}

// BindJSON decodes a JSON request body. On failure it writes a structured 400 BAD_REQUEST
// response and returns ok=false so the caller can return immediately.
func BindJSON(c fiber.Ctx, dst any) (bool, error) {
	if len(c.Body()) == 0 {
		return false, HTTPErrorWithCode(c, fiber.StatusBadRequest, ErrCodeBadRequest, errors.New("request body is required"), nil)
	}
	if err := c.Bind().Body(dst); err != nil {
		return false, HTTPErrorWithCode(c, fiber.StatusBadRequest, ErrCodeBadRequest, errors.New("invalid JSON request body"), nil)
	}
	return true, nil
}

// GlobalErrorHandler ensures even unhandled Fiber errors (404, 405, etc.) follow APIResponse.
func GlobalErrorHandler(c fiber.Ctx, err error) error {
	status := fiber.StatusInternalServerError
	var fiberErr *fiber.Error
	if errors.As(err, &fiberErr) {
		status = fiberErr.Code
	}
	return HTTPError(c, status, err)
}

func defaultErrorCodeForStatus(status int) string {
	switch status {
	case fiber.StatusBadRequest:
		return ErrCodeBadRequest
	case fiber.StatusUnauthorized:
		return ErrCodeUnauthorized
	case fiber.StatusForbidden:
		return ErrCodeForbidden
	case fiber.StatusNotFound:
		return ErrCodeNotFound
	case fiber.StatusConflict:
		return ErrCodeConflict
	case fiber.StatusTooManyRequests:
		return ErrCodeRateLimitExceeded
	case fiber.StatusNotImplemented:
		return ErrCodeNotImplemented
	default:
		if status >= 500 {
			return ErrCodeInternalServerError
		}
		return ErrCodeBadRequest
	}
}
