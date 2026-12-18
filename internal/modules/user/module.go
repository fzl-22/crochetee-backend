package user

import (
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"

	userhttp "crochetee/backend/internal/modules/user/delivery/http"
	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/modules/user/repository"
	"crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
)

type Module struct {
	Usecase                   usecase.AuthUsecase
	AccountUsecase            usecase.AccountUsecase
	AuthMiddleware            fiber.Handler
	RequireVerifiedMiddleware fiber.Handler
	RateLimiter               *middleware.RateLimiter
	handler                   *userhttp.Handler
}

func defaultRateLimiter() *middleware.RateLimiter {
	return middleware.NewRateLimiter(middleware.RateLimitConfig{
		AuthenticatedLimit:   120,
		UnauthenticatedLimit: 20,
		Window:               time.Minute,
	})
}

func defaultAuthRateLimiter() *middleware.RateLimiter {
	return middleware.NewRateLimiter(middleware.RateLimitConfig{
		AuthenticatedLimit:   120,
		UnauthenticatedLimit: 10,
		Window:               time.Minute,
	})
}

// EmailConfig selects between SMTP email delivery (when SMTPHost is non-empty)
// and log-based email output in local development.
type EmailConfig struct {
	FrontendURL  string
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	JWTSecret    string
	CookieDomain string
	CookieSecure bool
}

func NewModule(db *gorm.DB, hasher domain.PasswordHasher, logger *slog.Logger) *Module {
	repo := repository.NewPostgresUserRepository(db)
	emailSender := repository.NewLogEmailSender(logger)
	uc := usecase.NewAccountUsecase(repo, repo, emailSender, hasher, logger, repo)
	return NewModuleFromAccountUsecase(uc)
}

// NewModuleWithEmailConfig builds the user module with explicit frontend URL, SMTP, and JWT settings.
func NewModuleWithEmailConfig(db *gorm.DB, hasher domain.PasswordHasher, logger *slog.Logger, emailCfg EmailConfig) (*Module, error) {
	if strings.TrimSpace(emailCfg.JWTSecret) == "" {
		return nil, errors.New("JWT_SECRET must not be empty")
	}

	var emailSender domain.EmailSender
	if strings.TrimSpace(emailCfg.SMTPHost) != "" {
		smtpSender, err := repository.NewSMTPEmailSender(repository.SMTPConfig{
			Host:        emailCfg.SMTPHost,
			Port:        emailCfg.SMTPPort,
			User:        emailCfg.SMTPUser,
			Password:    emailCfg.SMTPPassword,
			From:        emailCfg.SMTPFrom,
			FrontendURL: emailCfg.FrontendURL,
		}, logger)
		if err != nil {
			return nil, err
		}
		emailSender = smtpSender
	} else {
		emailSender = repository.NewLogEmailSenderWithURL(logger, emailCfg.FrontendURL)
	}

	repo := repository.NewPostgresUserRepository(db)
	uc := usecase.NewAccountUsecaseWithJWTSecret(repo, repo, emailSender, hasher, logger, emailCfg.JWTSecret, repo)
	return newModuleWithOptions(uc, userhttp.CookieConfig{
		Domain: emailCfg.CookieDomain,
		Secure: emailCfg.CookieSecure,
	}), nil
}

func NewModuleFromAccountUsecase(uc usecase.AccountUsecase, rateLimiters ...*middleware.RateLimiter) *Module {
	return newModuleWithOptions(uc, userhttp.CookieConfig{}, rateLimiters...)
}

func newModuleWithOptions(uc usecase.AccountUsecase, cookieCfg userhttp.CookieConfig, rateLimiters ...*middleware.RateLimiter) *Module {
	limiter := defaultRateLimiter()
	authLimiter := defaultAuthRateLimiter()
	if len(rateLimiters) > 0 && rateLimiters[0] != nil {
		limiter = rateLimiters[0]
		authLimiter = rateLimiters[0]
	}
	authMW := userhttp.BearerAuth(uc, limiter)
	verifiedMW := userhttp.RequireVerifiedEmail()
	return &Module{
		Usecase:                   uc,
		AccountUsecase:            uc,
		AuthMiddleware:            authMW,
		RequireVerifiedMiddleware: verifiedMW,
		RateLimiter:               limiter,
		handler:                   userhttp.NewHandlerWithCookieConfig(authMW, uc, uc, cookieCfg, authLimiter.Middleware(), limiter.Middleware()),
	}
}

func (m *Module) RegisterRoutes(app *fiber.App) {
	m.handler.RegisterRoutes(app)
}
