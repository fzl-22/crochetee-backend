package repository

import (
	"context"
	"fmt"
	"log/slog"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"

	"crochetee/backend/internal/platform/observability"
)

// SMTPConfig holds settings required to send transactional emails over SMTP.
type SMTPConfig struct {
	Host        string
	Port        int
	User        string
	Password    string
	From        string
	FrontendURL string
}

type sendMailFunc func(addr string, a smtp.Auth, from string, to []string, msg []byte) error

// SMTPEmailSender delivers verification and password reset emails via SMTP.
type SMTPEmailSender struct {
	host        string
	port        int
	user        string
	password    string
	fromHeader  string
	fromAddress string
	frontendURL string
	logger      *slog.Logger
	sendMail    sendMailFunc
}

// NewSMTPEmailSender constructs an SMTPEmailSender with validated From and FrontendURL defaults.
func NewSMTPEmailSender(cfg SMTPConfig, logger *slog.Logger) (*SMTPEmailSender, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, fmt.Errorf("smtp host is required")
	}

	port := cfg.Port
	if port <= 0 {
		port = 587
	}

	fromHeader := strings.TrimSpace(cfg.From)
	if fromHeader == "" {
		fromHeader = "Crochetee <noreply@ahmadfaisal.dev>"
	}
	parsedFrom, err := mail.ParseAddress(fromHeader)
	if err != nil {
		return nil, fmt.Errorf("invalid smtp from address %q: %w", fromHeader, err)
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.FrontendURL), "/")
	if baseURL == "" {
		baseURL = "http://localhost:5173"
	}

	return &SMTPEmailSender{
		host:        host,
		port:        port,
		user:        strings.TrimSpace(cfg.User),
		password:    cfg.Password,
		fromHeader:  fromHeader,
		fromAddress: parsedFrom.Address,
		frontendURL: baseURL,
		logger:      logger,
		sendMail:    smtp.SendMail,
	}, nil
}

// SendVerificationEmail sends an account email verification link to the recipient.
func (s *SMTPEmailSender) SendVerificationEmail(ctx context.Context, toEmail, username, token string) error {
	ctx, span := observability.StartSpan(ctx, "SMTPEmailSender.SendVerificationEmail")
	defer span.End()

	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", s.frontendURL, url.QueryEscape(token))
	greeting := sanitizeHeaderValue(username)
	if greeting == "" {
		greeting = "there"
	}

	subject := "Verify your Crochetee email"
	body := fmt.Sprintf(
		"Hi %s,\r\n\r\n"+
			"Welcome to Crochetee! Please verify your email address by opening the link below:\r\n\r\n"+
			"%s\r\n\r\n"+
			"Or paste this verification token into the app:\r\n"+
			"%s\r\n\r\n"+
			"This link expires in 24 hours. If you did not create a Crochetee account, you can safely ignore this email.\r\n\r\n"+
			"— Crochetee\r\n",
		greeting, verifyURL, token,
	)

	if err := s.deliver(ctx, toEmail, subject, body); err != nil {
		observability.RecordError(ctx, err)
		return err
	}
	return nil
}

// SendPasswordResetEmail sends a password reset link to the recipient.
func (s *SMTPEmailSender) SendPasswordResetEmail(ctx context.Context, toEmail, username, token string) error {
	ctx, span := observability.StartSpan(ctx, "SMTPEmailSender.SendPasswordResetEmail")
	defer span.End()

	resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.frontendURL, url.QueryEscape(token))
	greeting := sanitizeHeaderValue(username)
	if greeting == "" {
		greeting = "there"
	}

	subject := "Reset your Crochetee password"
	body := fmt.Sprintf(
		"Hi %s,\r\n\r\n"+
			"We received a request to reset your Crochetee password. Open the link below to set a new password:\r\n\r\n"+
			"%s\r\n\r\n"+
			"Or paste this reset token into the app:\r\n"+
			"%s\r\n\r\n"+
			"This link expires in 1 hour. If you did not request a password reset, you can ignore this email.\r\n\r\n"+
			"— Crochetee\r\n",
		greeting, resetURL, token,
	)

	if err := s.deliver(ctx, toEmail, subject, body); err != nil {
		observability.RecordError(ctx, err)
		return err
	}
	return nil
}

func (s *SMTPEmailSender) deliver(ctx context.Context, toEmail, subject, body string) error {
	recipient, err := mail.ParseAddress(strings.TrimSpace(toEmail))
	if err != nil {
		return fmt.Errorf("invalid recipient email %q: %w", toEmail, err)
	}

	addr := fmt.Sprintf("%s:%d", s.host, s.port)
	var auth smtp.Auth
	if s.user != "" || s.password != "" {
		auth = smtp.PlainAuth("", s.user, s.password, s.host)
	}

	msg := buildMIMEPlainMessage(s.fromHeader, recipient.Address, subject, body)
	if err := s.sendMail(addr, auth, s.fromAddress, []string{recipient.Address}, msg); err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}

	if s.logger != nil {
		s.logger.InfoContext(ctx, "email sent via smtp", "to", recipient.Address, "subject", subject)
	}
	return nil
}

func buildMIMEPlainMessage(fromHeader, toAddress, subject, body string) []byte {
	headers := []string{
		fmt.Sprintf("From: %s", sanitizeHeaderValue(fromHeader)),
		fmt.Sprintf("To: %s", sanitizeHeaderValue(toAddress)),
		fmt.Sprintf("Subject: %s", sanitizeHeaderValue(subject)),
		"MIME-Version: 1.0",
		`Content-Type: text/plain; charset="UTF-8"`,
	}
	return []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + body)
}

func sanitizeHeaderValue(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}
