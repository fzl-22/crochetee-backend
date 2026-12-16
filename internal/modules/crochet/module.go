package crochet

import (
	"log/slog"

	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"

	crochethttp "crochetee/backend/internal/modules/crochet/delivery/http"
	"crochetee/backend/internal/modules/crochet/repository"
	"crochetee/backend/internal/modules/crochet/usecase"
)

type Module struct {
	Usecase usecase.CrochetUsecase
	handler *crochethttp.Handler
}

func NewModule(db *gorm.DB, authMiddleware fiber.Handler, logger *slog.Logger, verifiedMiddleware ...fiber.Handler) *Module {
	repo := repository.NewPostgresCrochetRepository(db)
	uc := usecase.NewCrochetUsecase(repo, logger)
	return NewModuleFromUsecase(uc, authMiddleware, verifiedMiddleware...)
}

func NewModuleFromUsecase(uc usecase.CrochetUsecase, authMiddleware fiber.Handler, verifiedMiddleware ...fiber.Handler) *Module {
	return &Module{
		Usecase: uc,
		handler: crochethttp.NewHandler(uc, authMiddleware, verifiedMiddleware...),
	}
}

func (m *Module) RegisterRoutes(app *fiber.App) {
	m.handler.RegisterRoutes(app)
}
