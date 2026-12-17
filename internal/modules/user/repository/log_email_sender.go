package repository

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// LogEmailSender logs verification and password reset links via slog.
// Replace with an SMTP/API sender in production.
type LogEmailSender struct {
	logger      *slog.Logger
	frontendURL string
}

func NewLogEmailSender(logger *slog.Logger) *LogEmailSender {
	return NewLogEmailSenderWithURL(logger, os.Getenv("FRONTEND_URL"))
}

// NewLogEmailSenderWithURL builds a LogEmailSender using the provided frontend base URL.
func NewLogEmailSenderWithURL(logger *slog.Logger, frontendURL string) *LogEmailSender {
	baseURL := strings.TrimRight(strings.TrimSpace(frontendURL), "/")
	if baseURL == "" {
		baseURL = "http://localhost:5173"
	}
	return &LogEmailSender{
		logger:      logger,
		frontendURL: baseURL,
	}
}

func (s *LogEmailSender) SendVerificationEmail(ctx context.Context, toEmail, username, token string) error {
	if s.logger != nil {
		verifyURL := fmt.Sprintf("%s/verify-email?token=%s", s.frontendURL, token)
		s.logger.InfoContext(ctx, "sending verification email",
			slog.String("to", toEmail),
			slog.String("username", username),
			slog.String("verify_url", verifyURL),
		)
	}
	return nil
}

func (s *LogEmailSender) SendPasswordResetEmail(ctx context.Context, toEmail, username, token string) error {
	if s.logger != nil {
		resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.frontendURL, token)
		s.logger.InfoContext(ctx, "sending password reset email",
			slog.String("to", toEmail),
			slog.String("username", username),
			slog.String("reset_url", resetURL),
		)
	}
	return nil
}
