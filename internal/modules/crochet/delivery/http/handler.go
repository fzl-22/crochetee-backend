package http

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"

	"crochetee/backend/internal/modules/crochet/domain"
	"crochetee/backend/internal/modules/crochet/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
	"crochetee/backend/internal/platform/observability"
)

type Handler struct {
	usecase            usecase.CrochetUsecase
	authMiddleware     fiber.Handler
	verifiedMiddleware fiber.Handler
}

func NewHandler(uc usecase.CrochetUsecase, authMiddleware fiber.Handler, verifiedMiddleware ...fiber.Handler) *Handler {
	var vMW fiber.Handler
	if len(verifiedMiddleware) > 0 && verifiedMiddleware[0] != nil {
		vMW = verifiedMiddleware[0]
	} else {
		vMW = func(c fiber.Ctx) error { return c.Next() }
	}
	return &Handler{
		usecase:            uc,
		authMiddleware:     authMiddleware,
		verifiedMiddleware: vMW,
	}
}

func (h *Handler) RegisterRoutes(app *fiber.App) {
	api := app.Group("/api/projects", h.authMiddleware)
	// Limited feature access: unverified users can still read/list projects
	api.Get("/", h.ListProjects)
	api.Get("/:id", h.GetProject)
	// Full feature access: creating, updating, and deleting require verified email
	api.Post("/", h.verifiedMiddleware, h.CreateProject)
	api.Put("/:id", h.verifiedMiddleware, h.UpdateProject)
	api.Delete("/:id", h.verifiedMiddleware, h.DeleteProject)
}

func (h *Handler) ListProjects(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.list_crochet_projects")
	defer span.End()
	c.SetContext(ctx)

	userID, _ := middleware.CurrentUserID(c)
	projects, err := h.usecase.ListProjects(c.Context(), userID)
	if err != nil {
		return mapError(c, err)
	}
	return c.JSON(projects)
}

func (h *Handler) GetProject(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.get_crochet_project")
	defer span.End()
	c.SetContext(ctx)

	userID, _ := middleware.CurrentUserID(c)
	id := strings.Clone(c.Params("id"))
	project, err := h.usecase.GetProject(c.Context(), userID, id)
	if err != nil {
		return mapError(c, err)
	}
	return c.JSON(project)
}

func (h *Handler) CreateProject(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.create_crochet_project")
	defer span.End()
	c.SetContext(ctx)

	userID, _ := middleware.CurrentUserID(c)
	var input domain.CrochetProject
	if err := c.Bind().Body(&input); err != nil {
		return middleware.HTTPError(c, fiber.StatusBadRequest, err)
	}

	created, err := h.usecase.CreateProject(c.Context(), userID, input)
	if err != nil {
		return mapError(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(created)
}

func (h *Handler) UpdateProject(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.update_crochet_project")
	defer span.End()
	c.SetContext(ctx)

	userID, _ := middleware.CurrentUserID(c)
	id := strings.Clone(c.Params("id"))
	var input domain.CrochetProject
	if err := c.Bind().Body(&input); err != nil {
		return middleware.HTTPError(c, fiber.StatusBadRequest, err)
	}

	updated, err := h.usecase.UpdateProject(c.Context(), userID, id, input)
	if err != nil {
		return mapError(c, err)
	}
	return c.JSON(updated)
}

func (h *Handler) DeleteProject(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.delete_crochet_project")
	defer span.End()
	c.SetContext(ctx)

	userID, _ := middleware.CurrentUserID(c)
	id := strings.Clone(c.Params("id"))
	if err := h.usecase.DeleteProject(c.Context(), userID, id); err != nil {
		return mapError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func mapError(c fiber.Ctx, err error) error {
	if errors.Is(err, domain.ErrUnauthorized) {
		return middleware.HTTPError(c, fiber.StatusUnauthorized, err)
	}
	if errors.Is(err, domain.ErrNotFound) {
		return middleware.HTTPError(c, fiber.StatusNotFound, err)
	}
	var badReqErr *usecase.BadRequestError
	if errors.As(err, &badReqErr) {
		return middleware.HTTPError(c, fiber.StatusBadRequest, badReqErr.Err)
	}
	return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
}
