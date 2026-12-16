package user

import (
	"log/slog"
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

func NewModule(db *gorm.DB, hasher domain.PasswordHasher, logger *slog.Logger) *Module {
	repo := repository.NewPostgresUserRepository(db)
	emailSender := repository.NewLogEmailSender(logger)
	uc := usecase.NewAccountUsecase(repo, repo, emailSender, hasher, logger, repo)
	return NewModuleFromAccountUsecase(uc)
}

func NewModuleFromAccountUsecase(uc usecase.AccountUsecase, rateLimiters ...*middleware.RateLimiter) *Module {
	limiter := defaultRateLimiter()
	if len(rateLimiters) > 0 && rateLimiters[0] != nil {
		limiter = rateLimiters[0]
	}
	authMW := userhttp.BearerAuth(uc, limiter)
	verifiedMW := userhttp.RequireVerifiedEmail()
	return &Module{
		Usecase:                   uc,
		AccountUsecase:            uc,
		AuthMiddleware:            authMW,
		RequireVerifiedMiddleware: verifiedMW,
		RateLimiter:               limiter,
		handler:                   userhttp.NewHandler(authMW, uc, uc, limiter.Middleware()),
	}
}

func (m *Module) RegisterRoutes(app *fiber.App) {
	m.handler.RegisterRoutes(app)
}
