package usecase

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"crochetee/backend/internal/modules/crochet/domain"
)

type mockCrochetRepo struct {
	projects map[string]domain.CrochetProject
}

func newMockCrochetRepo() *mockCrochetRepo {
	return &mockCrochetRepo{projects: make(map[string]domain.CrochetProject)}
}

func (m *mockCrochetRepo) ListByUser(_ context.Context, userID uuid.UUID) ([]domain.CrochetProject, error) {
	var out []domain.CrochetProject
	for _, p := range m.projects {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *mockCrochetRepo) FindByID(_ context.Context, id string, userID uuid.UUID) (*domain.CrochetProject, error) {
	p, ok := m.projects[id]
	if !ok || p.UserID != userID {
		return nil, domain.ErrNotFound
	}
	return &p, nil
}

func (m *mockCrochetRepo) Save(_ context.Context, project *domain.CrochetProject) error {
	m.projects[project.ID] = *project
	return nil
}

func (m *mockCrochetRepo) Delete(_ context.Context, id string, userID uuid.UUID) error {
	p, ok := m.projects[id]
	if !ok || p.UserID != userID {
		return domain.ErrNotFound
	}
	delete(m.projects, id)
	return nil
}

func sampleProjectInput() domain.CrochetProject {
	return domain.CrochetProject{
		Name:         "Pine Sweater Bunny",
		Category:     "bunny",
		HookID:       "hook-4.0",
		YarnWeightID: "worsted",
		Parts: []domain.CrochetPart{
			{
				ID:       "head",
				Name:     "Head & Body",
				Role:     "body",
				ColorHex: "#D8B994",
				Rounds: []domain.RoundInstruction{
					{ID: "r1", RoundNumber: 1, Instruction: "MR, 6 sc", StitchCount: 6, RepeatCount: 1},
				},
			},
		},
	}
}

func TestCrochetUsecaseCRUD(t *testing.T) {
	repo := newMockCrochetRepo()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	uc := NewCrochetUsecase(repo, logger)

	userA := uuid.New()
	userB := uuid.New()
	ctx := context.Background()

	// Unauthorized when userID is nil
	if _, err := uc.ListProjects(ctx, uuid.Nil); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}

	// Create
	created, err := uc.CreateProject(ctx, userA, sampleProjectInput())
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if created.ID == "" {
		t.Fatal("expected generated project ID")
	}

	// List scoped to userA
	listA, err := uc.ListProjects(ctx, userA)
	if err != nil || len(listA) != 1 {
		t.Fatalf("expected 1 project for userA, got %d (err=%v)", len(listA), err)
	}
	listB, err := uc.ListProjects(ctx, userB)
	if err != nil || len(listB) != 0 {
		t.Fatalf("expected 0 projects for userB, got %d (err=%v)", len(listB), err)
	}

	// UserB cannot get or update userA's project
	if _, err := uc.GetProject(ctx, userB, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for other user, got %v", err)
	}

	// Update
	updateInput := *created
	updateInput.Name = "Updated Bunny"
	updated, err := uc.UpdateProject(ctx, userA, created.ID, updateInput)
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if updated.Name != "Updated Bunny" {
		t.Fatalf("expected Updated Bunny, got %q", updated.Name)
	}

	// Delete
	if err := uc.DeleteProject(ctx, userA, created.ID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, err := uc.GetProject(ctx, userA, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestCrochetUsecaseValidation(t *testing.T) {
	uc := NewCrochetUsecase(newMockCrochetRepo(), nil)
	ctx := context.Background()
	userID := uuid.New()

	bad := sampleProjectInput()
	bad.Name = ""

	_, err := uc.CreateProject(ctx, userID, bad)
	var badReq *BadRequestError
	if !errors.As(err, &badReq) {
		t.Fatalf("expected BadRequestError, got %v", err)
	}
}
