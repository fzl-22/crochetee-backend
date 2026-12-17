package http

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"crochetee/backend/internal/modules/crochet/domain"
	"crochetee/backend/internal/modules/crochet/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
)

type stubRepo struct {
	store map[string]domain.CrochetProject
}

func (s *stubRepo) ListByUser(_ context.Context, userID uuid.UUID) ([]domain.CrochetProject, error) {
	out := make([]domain.CrochetProject, 0)
	for _, p := range s.store {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *stubRepo) FindByID(_ context.Context, id string, userID uuid.UUID) (*domain.CrochetProject, error) {
	p, ok := s.store[id]
	if !ok || p.UserID != userID {
		return nil, domain.ErrNotFound
	}
	return &p, nil
}

func (s *stubRepo) Save(_ context.Context, p *domain.CrochetProject) error {
	s.store[p.ID] = *p
	return nil
}

func (s *stubRepo) Delete(_ context.Context, id string, userID uuid.UUID) error {
	p, ok := s.store[id]
	if !ok || p.UserID != userID {
		return domain.ErrNotFound
	}
	delete(s.store, id)
	return nil
}

func setupTestApp(userID uuid.UUID) *fiber.App {
	repo := &stubRepo{store: make(map[string]domain.CrochetProject)}
	uc := usecase.NewCrochetUsecase(repo, nil)
	authMw := func(c fiber.Ctx) error {
		middleware.SetCurrentUser(c, userID, "crocheter")
		return c.Next()
	}
	app := fiber.New()
	NewHandler(uc, authMw).RegisterRoutes(app)
	return app
}

func TestCrochetHTTPHandlers(t *testing.T) {
	userID := uuid.New()
	app := setupTestApp(userID)

	// 1. POST /api/projects
	payload := `{"name":"Cocoa Teddy","category":"teddy","hookId":"hook-4.0","yarnWeightId":"worsted","parts":[{"id":"h1","name":"Head","role":"head","colorHex":"#D8A47F","rounds":[{"id":"r1","roundNumber":1,"instruction":"MR, 6 sc","stitchCount":6,"repeatCount":1}],"layout":{"x":0,"y":0,"rotation":0,"zIndex":1}}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/projects", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var createdEnvelope struct {
		Status bool                  `json:"status"`
		Data   domain.CrochetProject `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdEnvelope); err != nil {
		t.Fatalf("decode created failed: %v", err)
	}
	if !createdEnvelope.Status {
		t.Fatal("expected status=true on create")
	}
	created := createdEnvelope.Data

	// 2. GET /api/projects
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/api/projects", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on list, got %v (err=%v)", resp.StatusCode, err)
	}
	var listEnvelope struct {
		Status bool                    `json:"status"`
		Data   []domain.CrochetProject `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listEnvelope); err != nil {
		t.Fatalf("decode list failed: %v", err)
	}
	if !listEnvelope.Status || len(listEnvelope.Data) != 1 || listEnvelope.Data[0].ID != created.ID {
		t.Fatalf("expected 1 project matching %s, got %+v", created.ID, listEnvelope)
	}

	// 3. PUT /api/projects/:id
	updateBody := `{"name":"Cocoa Teddy v2","category":"teddy","hookId":"hook-4.5","yarnWeightId":"worsted","parts":[]}`
	putReq := httptest.NewRequest(http.MethodPut, "/api/projects/"+created.ID, bytes.NewBufferString(updateBody))
	putReq.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(putReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on update, got %v (err=%v)", resp.StatusCode, err)
	}

	// 4. GET /api/projects/:id
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/api/projects/"+created.ID, nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on get, got %v (err=%v)", resp.StatusCode, err)
	}
	var fetchEnvelope struct {
		Status bool                  `json:"status"`
		Data   domain.CrochetProject `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&fetchEnvelope)
	if !fetchEnvelope.Status || fetchEnvelope.Data.Name != "Cocoa Teddy v2" {
		t.Fatalf("expected updated name, got %+v", fetchEnvelope)
	}

	// 5. DELETE /api/projects/:id
	delReq := httptest.NewRequest(http.MethodDelete, "/api/projects/"+created.ID, nil)
	resp, err = app.Test(delReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %v (err=%v)", resp.StatusCode, err)
	}

	// 6. GET deleted project -> 404 with error_code=NOT_FOUND
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/api/projects/"+created.ID, nil))
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %v (err=%v)", resp.StatusCode, err)
	}
	var notFoundEnv struct {
		Status    bool   `json:"status"`
		ErrorCode string `json:"error_code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&notFoundEnv)
	if notFoundEnv.Status || notFoundEnv.ErrorCode != "NOT_FOUND" {
		t.Fatalf("expected status=false error_code=NOT_FOUND, got %+v", notFoundEnv)
	}
}
