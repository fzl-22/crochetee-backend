package usecase

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"crochetee/backend/internal/modules/crochet/domain"
)

type BadRequestError struct {
	Err error
}

func (e *BadRequestError) Error() string {
	return e.Err.Error()
}

func (e *BadRequestError) Unwrap() error {
	return e.Err
}

type CrochetUsecase interface {
	ListProjects(ctx context.Context, userID uuid.UUID) ([]domain.CrochetProject, error)
	GetProject(ctx context.Context, userID uuid.UUID, id string) (*domain.CrochetProject, error)
	CreateProject(ctx context.Context, userID uuid.UUID, input domain.CrochetProject) (*domain.CrochetProject, error)
	UpdateProject(ctx context.Context, userID uuid.UUID, id string, input domain.CrochetProject) (*domain.CrochetProject, error)
	DeleteProject(ctx context.Context, userID uuid.UUID, id string) error
}

type crochetUsecase struct {
	repo   domain.CrochetProjectRepository
	logger *slog.Logger
}

func NewCrochetUsecase(repo domain.CrochetProjectRepository, logger *slog.Logger) CrochetUsecase {
	return &crochetUsecase{
		repo:   repo,
		logger: logger,
	}
}

func (u *crochetUsecase) ListProjects(ctx context.Context, userID uuid.UUID) ([]domain.CrochetProject, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	return u.repo.ListByUser(ctx, userID)
}

func (u *crochetUsecase) GetProject(ctx context.Context, userID uuid.UUID, id string) (*domain.CrochetProject, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	if strings.TrimSpace(id) == "" {
		return nil, &BadRequestError{Err: domain.ErrInvalidInput}
	}
	return u.repo.FindByID(ctx, id, userID)
}

func (u *crochetUsecase) CreateProject(ctx context.Context, userID uuid.UUID, input domain.CrochetProject) (*domain.CrochetProject, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	now := time.Now().UTC()
	project := input
	if strings.TrimSpace(project.ID) == "" {
		project.ID = uuid.NewString()
	}
	project.UserID = userID
	project.Name = strings.TrimSpace(project.Name)
	if project.Category == "" {
		project.Category = "custom"
	}
	if project.Parts == nil {
		project.Parts = []domain.CrochetPart{}
	}
	project.CreatedAt = now
	project.UpdatedAt = now

	if err := project.Validate(); err != nil {
		return nil, &BadRequestError{Err: err}
	}

	if err := u.repo.Save(ctx, &project); err != nil {
		return nil, err
	}

	if u.logger != nil {
		u.logger.InfoContext(ctx, "created crochet project",
			slog.String("project_id", project.ID),
			slog.String("user_id", userID.String()),
			slog.Int("total_stitches", project.TotalStitches()),
		)
	}
	return &project, nil
}

func (u *crochetUsecase) UpdateProject(ctx context.Context, userID uuid.UUID, id string, input domain.CrochetProject) (*domain.CrochetProject, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	existing, err := u.repo.FindByID(ctx, id, userID)
	if err != nil {
		return nil, err
	}

	updated := input
	updated.ID = existing.ID
	updated.UserID = userID
	updated.Name = strings.TrimSpace(updated.Name)
	if updated.Category == "" {
		updated.Category = existing.Category
	}
	if updated.Parts == nil {
		updated.Parts = []domain.CrochetPart{}
	}
	updated.CreatedAt = existing.CreatedAt
	updated.UpdatedAt = time.Now().UTC()

	if err := updated.Validate(); err != nil {
		return nil, &BadRequestError{Err: err}
	}

	if err := u.repo.Save(ctx, &updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

func (u *crochetUsecase) DeleteProject(ctx context.Context, userID uuid.UUID, id string) error {
	if userID == uuid.Nil {
		return domain.ErrUnauthorized
	}
	if strings.TrimSpace(id) == "" {
		return &BadRequestError{Err: domain.ErrInvalidInput}
	}
	return u.repo.Delete(ctx, id, userID)
}
