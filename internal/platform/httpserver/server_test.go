package httpserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	crochetmodule "crochetee/backend/internal/modules/crochet"
	crochetdomain "crochetee/backend/internal/modules/crochet/domain"
	"crochetee/backend/internal/modules/system"
	usermodule "crochetee/backend/internal/modules/user"
	userdomain "crochetee/backend/internal/modules/user/domain"
	userusecase "crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver"
	"crochetee/backend/internal/platform/security"
)

var testFrodoID = uuid.MustParse("01939b9e-7890-7000-8000-000000000001")

type fakeAccountUC struct {
	jwt *security.JWTManager
}

func (f *fakeAccountUC) Authenticate(_ context.Context, username, password string) (*userdomain.User, error) {
	if username == "frodo" && password == "ofTheNineFingers" {
		return &userdomain.User{ID: testFrodoID, Username: "frodo", EmailVerified: true}, nil
	}
	return nil, userdomain.ErrUnauthorized
}

func (f *fakeAccountUC) Register(context.Context, userusecase.RegisterInput) (*userdomain.User, error) {
	return nil, nil
}
func (f *fakeAccountUC) AcceptEULA(_ context.Context, id uuid.UUID, version, _, _ string) (*userdomain.User, error) {
	return &userdomain.User{ID: id, Username: "frodo", EmailVerified: true, EULAVersion: version}, nil
}
func (f *fakeAccountUC) GetActiveEULA(context.Context) (*userdomain.EULADocument, error) {
	d := userdomain.GetCurrentEULA()
	return &d, nil
}
func (f *fakeAccountUC) ListEULAVersions(context.Context) ([]userdomain.EULADocument, error) {
	return []userdomain.EULADocument{userdomain.GetCurrentEULA()}, nil
}
func (f *fakeAccountUC) CompareEULA(_ context.Context, from, to string) (*userdomain.EULAComparison, error) {
	d := userdomain.GetCurrentEULA()
	cmp := userdomain.ComputeEULADiff(d, d)
	cmp.FromVersion = from
	cmp.ToVersion = to
	return &cmp, nil
}
func (f *fakeAccountUC) VerifyEmail(context.Context, string) error         { return nil }
func (f *fakeAccountUC) ResendVerification(context.Context, string) error  { return nil }
func (f *fakeAccountUC) ForgotPassword(context.Context, string) error      { return nil }
func (f *fakeAccountUC) ResetPassword(context.Context, string, string) error { return nil }
func (f *fakeAccountUC) ChangePassword(context.Context, uuid.UUID, string, string) error {
	return nil
}
func (f *fakeAccountUC) GetProfile(_ context.Context, id uuid.UUID) (*userdomain.User, error) {
	return &userdomain.User{ID: id, Username: "frodo", EmailVerified: true}, nil
}
func (f *fakeAccountUC) IssueTokenPair(_ context.Context, user *userdomain.User) (*userdomain.TokenPair, error) {
	tok, jti, _, err := f.jwt.IssueAccessToken(user.ID, user.Username, user.EmailVerified, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &userdomain.TokenPair{
		AccessToken:  tok,
		RefreshToken: "fake-refresh",
		JTI:          jti,
		ExpiresIn:    900,
		User:         user,
	}, nil
}
func (f *fakeAccountUC) RefreshSession(context.Context, string) (*userdomain.TokenPair, error) {
	return nil, userdomain.ErrUnauthorized
}
func (f *fakeAccountUC) Logout(context.Context, uuid.UUID, string, int64, string) error { return nil }
func (f *fakeAccountUC) ValidateAccessToken(_ context.Context, token string) (*security.AccessClaims, error) {
	claims, err := f.jwt.ParseAccessToken(token, time.Now().UTC())
	if err != nil {
		return nil, userdomain.ErrUnauthorized
	}
	return claims, nil
}

type fakeCrochetUC struct {
	projects map[string]crochetdomain.CrochetProject
}

func (f *fakeCrochetUC) ListProjects(_ context.Context, userID uuid.UUID) ([]crochetdomain.CrochetProject, error) {
	out := make([]crochetdomain.CrochetProject, 0)
	for _, p := range f.projects {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeCrochetUC) GetProject(_ context.Context, userID uuid.UUID, id string) (*crochetdomain.CrochetProject, error) {
	p, ok := f.projects[id]
	if !ok || p.UserID != userID {
		return nil, crochetdomain.ErrNotFound
	}
	return &p, nil
}

func (f *fakeCrochetUC) CreateProject(_ context.Context, userID uuid.UUID, input crochetdomain.CrochetProject) (*crochetdomain.CrochetProject, error) {
	if userID == uuid.Nil {
		return nil, crochetdomain.ErrUnauthorized
	}
	input.ID = "proj-1"
	input.UserID = userID
	f.projects[input.ID] = input
	return &input, nil
}

func (f *fakeCrochetUC) UpdateProject(_ context.Context, userID uuid.UUID, id string, input crochetdomain.CrochetProject) (*crochetdomain.CrochetProject, error) {
	p, ok := f.projects[id]
	if !ok || p.UserID != userID {
		return nil, crochetdomain.ErrNotFound
	}
	input.ID = id
	input.UserID = userID
	f.projects[id] = input
	return &input, nil
}

func (f *fakeCrochetUC) DeleteProject(_ context.Context, userID uuid.UUID, id string) error {
	p, ok := f.projects[id]
	if !ok || p.UserID != userID {
		return crochetdomain.ErrNotFound
	}
	delete(f.projects, id)
	return nil
}

type txProbeModule struct {
	sawTxnOnHealthz atomic.Bool
	sawTxnOnIndex   atomic.Bool
}

func (m *txProbeModule) RegisterRoutes(app *fiber.App) {
	app.Use(func(c fiber.Ctx) error {
		hasSpan := trace.SpanFromContext(c.Context()).SpanContext().IsValid()
		switch c.Path() {
		case "/healthz", "/readyz":
			if hasSpan {
				m.sawTxnOnHealthz.Store(true)
			}
		case "/":
			if hasSpan {
				m.sawTxnOnIndex.Store(true)
			}
		}
		return c.Next()
	})
}

func TestServerModulesIntegration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	crochetUC := &fakeCrochetUC{projects: make(map[string]crochetdomain.CrochetProject)}

	prevTP := otel.GetTracerProvider()
	tp := sdktrace.NewTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
	})

	var (
		shutdownCalled atomic.Bool
		dbHealthy      atomic.Bool
	)
	dbHealthy.Store(true)

	probeMod := &txProbeModule{}
	userMod := usermodule.NewModuleFromAccountUsecase(&fakeAccountUC{
		jwt: security.NewJWTManager("test-secret", 15*time.Minute),
	})
	systemMod := system.NewModule(
		"development",
		func() { shutdownCalled.Store(true) },
		userMod.AuthMiddleware,
		func(_ context.Context) error {
			if !dbHealthy.Load() {
				return errors.New("postgres down")
			}
			return nil
		},
	)
	crochetMod := crochetmodule.NewModuleFromUsecase(crochetUC, userMod.AuthMiddleware, userMod.RequireVerifiedMiddleware)

	srv := httpserver.New(httpserver.ServerConfig{
		Port:       0,
		Logger:     logger,
		EnableHSTS: true,
		Modules: []httpserver.RouteRegistrar{
			probeMod,
			systemMod,
			userMod,
			crochetMod,
		},
	})
	app := srv.App()

	// 1. GET /
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%v err=%v", resp.StatusCode, err)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Error("expected Strict-Transport-Security header when EnableHSTS=true")
	}
	if !probeMod.sawTxnOnIndex.Load() {
		t.Error("expected New Relic transaction on GET /")
	}

	// 2. GET /healthz and /readyz (healthy DB -> 200, unhealthy DB -> 503, recovered DB -> 200)
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%v err=%v", resp.StatusCode, err)
	}
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status=%v err=%v", resp.StatusCode, err)
	}
	if probeMod.sawTxnOnHealthz.Load() {
		t.Error("expected /healthz and /readyz to skip New Relic transactions")
	}

	dbHealthy.Store(false)
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz with down DB status = %d, want 503", resp.StatusCode)
	}
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz with down DB status = %d, want 200", resp.StatusCode)
	}
	dbHealthy.Store(true)
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /readyz after DB recovery status = %d, want 200", resp.StatusCode)
	}

	// 3. POST /api/login unauthorized (empty body -> 400 BAD_REQUEST, wrong creds -> 401 INVALID_CREDENTIALS) vs authorized
	resp, _ = app.Test(httptest.NewRequest(http.MethodPost, "/api/login", nil))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty /api/login status = %d, want 400", resp.StatusCode)
	}
	wrongCredsReq := httptest.NewRequest(
		http.MethodPost,
		"/api/login",
		strings.NewReader(`{"identifier":"frodo","password":"wrong"}`),
	)
	wrongCredsReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(wrongCredsReq)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong credentials /api/login status = %d, want 401", resp.StatusCode)
	}

	loginReq := httptest.NewRequest(
		http.MethodPost,
		"/api/login",
		strings.NewReader(`{"identifier":"frodo","password":"ofTheNineFingers"}`),
	)
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", "https://crochetee.ahmadfaisal.dev")
	resp, _ = app.Test(loginReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /api/login status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("expected Access-Control-Allow-Credentials=true, got %q", resp.Header.Get("Access-Control-Allow-Credentials"))
	}
	var loginPayload struct {
		Status bool           `json:"status"`
		Data   map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginPayload)
	if !loginPayload.Status || loginPayload.Data["tokenType"] != "Cookie" {
		t.Fatalf("expected status=true and tokenType=Cookie from /api/login, got %+v", loginPayload)
	}
	var accessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "crochetee_access_token" {
			accessCookie = c
			break
		}
	}
	if accessCookie == nil || !accessCookie.HttpOnly || accessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict crochetee_access_token cookie, got %+v", accessCookie)
	}

	// 4. POST /api/projects and GET /api/projects
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/projects",
		strings.NewReader(`{"name":"Pine Bunny","category":"bunny","hookId":"hook-4.0","yarnWeightId":"worsted","parts":[]}`),
	)
	createReq.AddCookie(accessCookie)
	createReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(createReq)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/projects status = %d, want 201", resp.StatusCode)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	listReq.AddCookie(accessCookie)
	resp, _ = app.Test(listReq)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/projects status = %d, want 200", resp.StatusCode)
	}

	// 7. POST /debug/shutdown (requires auth + non-production env)
	resp, _ = app.Test(httptest.NewRequest(http.MethodPost, "/debug/shutdown", nil))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated POST /debug/shutdown status = %d, want 401", resp.StatusCode)
	}

	shutdownReq := httptest.NewRequest(http.MethodPost, "/debug/shutdown", nil)
	shutdownReq.AddCookie(accessCookie)
	resp, _ = app.Test(shutdownReq)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("authenticated POST /debug/shutdown status = %d, want 200", resp.StatusCode)
	}

	// 8. Disallowed Origin / Sec-Fetch-Site cross-site rejected on mutations (CSRF defense)
	csrfOriginReq := httptest.NewRequest(http.MethodPost, "/api/projects", strings.NewReader(`{}`))
	csrfOriginReq.AddCookie(accessCookie)
	csrfOriginReq.Header.Set("Origin", "https://attacker.example")
	resp, _ = app.Test(csrfOriginReq)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("disallowed Origin POST /api/projects status = %d, want 403", resp.StatusCode)
	}

	csrfFetchSiteReq := httptest.NewRequest(http.MethodPost, "/api/projects", strings.NewReader(`{}`))
	csrfFetchSiteReq.AddCookie(accessCookie)
	csrfFetchSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, _ = app.Test(csrfFetchSiteReq)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site POST /api/projects status = %d, want 403", resp.StatusCode)
	}

	// 9. /readyz flips to 503 once shutdown has been signaled
	systemMod.MarkShuttingDown()
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz after shutdown status = %d, want 503", resp.StatusCode)
	}
	// /healthz stays 200 while the process is still up
	resp, _ = app.Test(httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz after shutdown status = %d, want 200", resp.StatusCode)
	}
}

func TestServerTrustProxyResolvesClientIP(t *testing.T) {
	var seenIP string
	probeMod := &ipCaptureModule{onHit: func(ip string) { seenIP = ip }}
	srv := httpserver.New(httpserver.ServerConfig{
		Port:           0,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustProxy:     true,
		TrustedProxies: []string{"0.0.0.0/32"},
		Modules:        []httpserver.RouteRegistrar{probeMod},
	})
	req := httptest.NewRequest(http.MethodGet, "/ip", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.42")
	resp, err := srv.App().Test(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ip status=%v err=%v", resp.StatusCode, err)
	}
	if seenIP != "198.51.100.42" {
		t.Fatalf("expected resolved X-Forwarded-For IP 198.51.100.42, got %q", seenIP)
	}

	// Without TrustProxy, forwarding header must be ignored
	untrustedSrv := httpserver.New(httpserver.ServerConfig{
		Port:       0,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustProxy: false,
		Modules:    []httpserver.RouteRegistrar{probeMod},
	})
	req2 := httptest.NewRequest(http.MethodGet, "/ip", nil)
	req2.Header.Set("X-Forwarded-For", "198.51.100.42")
	resp2, err := untrustedSrv.App().Test(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("untrusted GET /ip status=%v err=%v", resp2.StatusCode, err)
	}
	if seenIP == "198.51.100.42" {
		t.Fatalf("expected forwarding header to be ignored when TrustProxy=false, got %q", seenIP)
	}
}

type ipCaptureModule struct {
	onHit func(string)
}

func (m *ipCaptureModule) RegisterRoutes(app *fiber.App) {
	app.Get("/ip", func(c fiber.Ctx) error {
		m.onHit(c.IP())
		return c.SendStatus(fiber.StatusOK)
	})
}
