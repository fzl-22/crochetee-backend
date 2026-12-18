package http_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	crochetmodule "crochetee/backend/internal/modules/crochet"
	crochetdomain "crochetee/backend/internal/modules/crochet/domain"
	crochetusecase "crochetee/backend/internal/modules/crochet/usecase"
	usermodule "crochetee/backend/internal/modules/user"
	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
)

type memUserRepo struct {
	users           map[string]domain.User
	tokens          map[string]domain.UserToken
	refreshTokens   map[string]domain.RefreshToken
	revokedJTIs     map[uuid.UUID]bool
	eulaAcceptances []domain.UserEULAAcceptance
	eulaDocs        map[string]domain.EULADocument
}

func newMemUserRepo() *memUserRepo {
	v1 := domain.GetCurrentEULA()
	return &memUserRepo{
		users:         make(map[string]domain.User),
		tokens:        make(map[string]domain.UserToken),
		refreshTokens: make(map[string]domain.RefreshToken),
		revokedJTIs:   make(map[uuid.UUID]bool),
		eulaDocs:      map[string]domain.EULADocument{v1.Version: v1},
	}
}

func (m *memUserRepo) GetByUsername(_ context.Context, username string) (*domain.User, error) {
	u, ok := m.users[username]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &u, nil
}

func (m *memUserRepo) GetByEmail(_ context.Context, email string) (*domain.User, error) {
	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			c := u
			return &c, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *memUserRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.User, error) {
	for _, u := range m.users {
		if u.ID == id {
			c := u
			return &c, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *memUserRepo) Create(_ context.Context, user *domain.User) error {
	if _, exists := m.users[user.Username]; exists {
		return domain.ErrConflict
	}
	m.users[user.Username] = *user
	return nil
}

func (m *memUserRepo) MarkEmailVerified(_ context.Context, userID uuid.UUID, verifiedAt time.Time) error {
	for k, u := range m.users {
		if u.ID == userID {
			u.EmailVerified = true
			u.EmailVerifiedAt = &verifiedAt
			m.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

func (m *memUserRepo) UpdatePassword(_ context.Context, userID uuid.UUID, passwordHash string) error {
	for k, u := range m.users {
		if u.ID == userID {
			u.PasswordHash = passwordHash
			m.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

func (m *memUserRepo) CreateToken(_ context.Context, token *domain.UserToken) error {
	m.tokens[token.TokenHash] = *token
	return nil
}

func (m *memUserRepo) FindValidToken(_ context.Context, tokenHash string, purpose domain.TokenPurpose, now time.Time) (*domain.UserToken, error) {
	tok, ok := m.tokens[tokenHash]
	if !ok || tok.Purpose != purpose || tok.UsedAt != nil || !tok.ExpiresAt.After(now) {
		return nil, domain.ErrInvalidToken
	}
	return &tok, nil
}

func (m *memUserRepo) MarkTokenUsed(_ context.Context, tokenID uuid.UUID, usedAt time.Time) error {
	for k, tok := range m.tokens {
		if tok.ID == tokenID {
			tok.UsedAt = &usedAt
			m.tokens[k] = tok
			return nil
		}
	}
	return nil
}

func (m *memUserRepo) CreateRefreshToken(_ context.Context, token *domain.RefreshToken) error {
	m.refreshTokens[token.TokenHash] = *token
	return nil
}

func (m *memUserRepo) FindRefreshTokenByHash(_ context.Context, tokenHash string) (*domain.RefreshToken, error) {
	tok, ok := m.refreshTokens[tokenHash]
	if !ok {
		return nil, domain.ErrInvalidToken
	}
	return &tok, nil
}

func (m *memUserRepo) RevokeRefreshToken(_ context.Context, tokenID uuid.UUID, revokedAt time.Time) error {
	for k, tok := range m.refreshTokens {
		if tok.ID == tokenID {
			tok.RevokedAt = &revokedAt
			m.refreshTokens[k] = tok
		}
	}
	return nil
}

func (m *memUserRepo) RevokeAllUserRefreshTokens(_ context.Context, userID uuid.UUID, revokedAt time.Time) error {
	for k, tok := range m.refreshTokens {
		if tok.UserID == userID && tok.RevokedAt == nil {
			tok.RevokedAt = &revokedAt
			m.refreshTokens[k] = tok
		}
	}
	return nil
}

func (m *memUserRepo) RevokeJTI(_ context.Context, jti uuid.UUID, _ uuid.UUID, _ time.Time) error {
	m.revokedJTIs[jti] = true
	return nil
}

func (m *memUserRepo) IsJTIRevoked(_ context.Context, jti uuid.UUID) (bool, error) {
	return m.revokedJTIs[jti], nil
}

func (m *memUserRepo) GetActiveEULA(_ context.Context) (*domain.EULADocument, error) {
	for _, d := range m.eulaDocs {
		if d.IsActive {
			c := d
			return &c, nil
		}
	}
	return nil, domain.ErrEULANotFound
}

func (m *memUserRepo) GetEULAByVersion(_ context.Context, version string) (*domain.EULADocument, error) {
	d, ok := m.eulaDocs[version]
	if !ok {
		return nil, domain.ErrEULANotFound
	}
	return &d, nil
}

func (m *memUserRepo) ListEULAVersions(_ context.Context) ([]domain.EULADocument, error) {
	out := make([]domain.EULADocument, 0, len(m.eulaDocs))
	for _, d := range m.eulaDocs {
		out = append(out, d)
	}
	return out, nil
}

func (m *memUserRepo) RecordEULAAcceptance(_ context.Context, acceptance *domain.UserEULAAcceptance) error {
	m.eulaAcceptances = append(m.eulaAcceptances, *acceptance)
	return nil
}

func (m *memUserRepo) UpdateUserEULA(_ context.Context, userID uuid.UUID, version string, acceptedAt time.Time) error {
	for k, u := range m.users {
		if u.ID == userID {
			u.EULAVersion = version
			u.EULAAcceptedAt = &acceptedAt
			m.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

type memEmailSender struct {
	verifyToken string
	resetToken  string
}

func (e *memEmailSender) SendVerificationEmail(_ context.Context, _, _, token string) error {
	e.verifyToken = token
	return nil
}

func (e *memEmailSender) SendPasswordResetEmail(_ context.Context, _, _, token string) error {
	e.resetToken = token
	return nil
}

type memHasher struct{}

func (memHasher) Hash(_ context.Context, password string) (string, error) {
	return "h:" + password, nil
}

func (memHasher) Compare(_ context.Context, password, encodedHash string) (bool, error) {
	return "h:"+password == encodedHash, nil
}

type memCrochetRepo struct {
	store map[string]crochetdomain.CrochetProject
}

func (r *memCrochetRepo) ListByUser(_ context.Context, userID uuid.UUID) ([]crochetdomain.CrochetProject, error) {
	out := make([]crochetdomain.CrochetProject, 0)
	for _, p := range r.store {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *memCrochetRepo) FindByID(_ context.Context, id string, userID uuid.UUID) (*crochetdomain.CrochetProject, error) {
	p, ok := r.store[id]
	if !ok || p.UserID != userID {
		return nil, crochetdomain.ErrNotFound
	}
	return &p, nil
}

func (r *memCrochetRepo) Save(_ context.Context, p *crochetdomain.CrochetProject) error {
	r.store[p.ID] = *p
	return nil
}

func (r *memCrochetRepo) Delete(_ context.Context, id string, userID uuid.UUID) error {
	delete(r.store, id)
	return nil
}

func TestAccountFlowAndLimitedFeaturesWhenUnverified(t *testing.T) {
	userRepo := newMemUserRepo()
	mailer := &memEmailSender{}
	accUC := usecase.NewAccountUsecaseWithJWTSecret(userRepo, userRepo, mailer, memHasher{}, nil, "test-jwt-secret-at-least-32-characters", userRepo)
	userMod := usermodule.NewModuleFromAccountUsecase(accUC, middleware.NewRateLimiter(middleware.RateLimitConfig{
		AuthenticatedLimit:   120,
		UnauthenticatedLimit: 50,
		Window:               time.Minute,
	}))

	crochetUC := crochetusecase.NewCrochetUsecase(&memCrochetRepo{store: make(map[string]crochetdomain.CrochetProject)}, nil)
	crochetMod := crochetmodule.NewModuleFromUsecase(crochetUC, userMod.AuthMiddleware, userMod.RequireVerifiedMiddleware)

	app := fiber.New()
	userMod.RegisterRoutes(app)
	crochetMod.RegisterRoutes(app)

	// 0. GET /api/eula, /api/eula/versions, and /api/eula/compare
	eulaResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/eula", nil))
	if err != nil || eulaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/eula status=%v err=%v", eulaResp.StatusCode, err)
	}
	versionsResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/eula/versions", nil))
	if err != nil || versionsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/eula/versions status=%v err=%v", versionsResp.StatusCode, err)
	}
	cmpResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/eula/compare?from="+domain.CurrentEULAVersion+"&to="+domain.CurrentEULAVersion, nil))
	if err != nil || cmpResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/eula/compare status=%v err=%v", cmpResp.StatusCode, err)
	}

	// 1a. Register without accepting EULA -> 400 EULA_REQUIRED
	badRegReq := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"username":"bunny","email":"bunny@yarn.shop","password":"password123","eulaAccepted":false}`))
	badRegReq.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(badRegReq)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when eulaAccepted=false, got %d (err=%v)", resp.StatusCode, err)
	}
	var eulaErrEnv struct {
		Status    bool   `json:"status"`
		ErrorCode string `json:"error_code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&eulaErrEnv)
	if eulaErrEnv.Status || eulaErrEnv.ErrorCode != "EULA_REQUIRED" {
		t.Fatalf("expected EULA_REQUIRED error_code, got %+v", eulaErrEnv)
	}

	// 1b. Register with EULA accepted
	regReq := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"username":"bunny","email":"bunny@yarn.shop","password":"Password123!","eulaAccepted":true,"eulaVersion":"`+domain.CurrentEULAVersion+`"}`))
	regReq.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(regReq)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/register status=%v err=%v", resp.StatusCode, err)
	}

	// 2. Login succeeds while unverified, returning limitedAccess=true + HttpOnly SameSite=Strict cookies (no tokens in JSON)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"bunny@yarn.shop","password":"Password123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(loginReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/login status=%v err=%v", resp.StatusCode, err)
	}
	var loginEnv struct {
		Status bool           `json:"status"`
		Data   map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginEnv)
	loginBody := loginEnv.Data
	if !loginEnv.Status || loginBody["limitedAccess"] != true {
		t.Fatalf("expected status=true and limitedAccess=true for unverified user, got %+v", loginEnv)
	}
	if _, leaked := loginBody["accessToken"]; leaked {
		t.Fatalf("accessToken must not be returned in JSON body")
	}
	if _, leaked := loginBody["refreshToken"]; leaked {
		t.Fatalf("refreshToken must not be returned in JSON body")
	}
	unverifiedAccessCookie := mustCookie(t, resp, "crochetee_access_token")
	unverifiedRefreshCookie := mustCookie(t, resp, "crochetee_refresh_token")

	// Basic Auth header must be rejected with structured 401 UNAUTHORIZED
	basicReq := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	basicReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bunny@yarn.shop:password123")))
	resp, _ = app.Test(basicReq)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Basic Auth is used, got %d", resp.StatusCode)
	}
	var unauthEnv struct {
		Status    bool   `json:"status"`
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&unauthEnv)
	if unauthEnv.Status || unauthEnv.ErrorCode != "UNAUTHORIZED" || unauthEnv.Message != "Unauthorized" {
		t.Fatalf("unexpected 401 envelope: %+v", unauthEnv)
	}

	// 3. Unverified user CAN read/list projects (limited feature) via HttpOnly cookie
	listReq := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	listReq.AddCookie(unverifiedAccessCookie)
	resp, _ = app.Test(listReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/projects for unverified user, got %d", resp.StatusCode)
	}

	// 4. Unverified user CANNOT create projects -> 403 EMAIL_NOT_VERIFIED
	projBody := `{"name":"Pine Bunny","category":"bunny","hookId":"hook-4.0","yarnWeightId":"worsted","parts":[]}`
	createReq := httptest.NewRequest(http.MethodPost, "/api/projects", bytes.NewBufferString(projBody))
	createReq.AddCookie(unverifiedAccessCookie)
	createReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(createReq)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified POST /api/projects, got %d", resp.StatusCode)
	}
	var forbiddenEnv struct {
		Status    bool           `json:"status"`
		ErrorCode string         `json:"error_code"`
		Data      map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&forbiddenEnv)
	if forbiddenEnv.Status || forbiddenEnv.ErrorCode != "EMAIL_NOT_VERIFIED" || forbiddenEnv.Data["limited"] != true {
		t.Fatalf("unexpected 403 envelope: %+v", forbiddenEnv)
	}

	// 5. GET /api/verify-email must not exist (only POST should verify tokens)
	getVerifyReq := httptest.NewRequest(http.MethodGet, "/api/verify-email?token="+mailer.verifyToken, nil)
	resp, _ = app.Test(getVerifyReq)
	if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected GET /api/verify-email to be disallowed (405/404), got %d", resp.StatusCode)
	}

	// Verify email via POST and refresh session via HttpOnly refresh cookie to obtain verified access cookie
	verifyReq := httptest.NewRequest(http.MethodPost, "/api/verify-email", strings.NewReader(`{"token":"`+mailer.verifyToken+`"}`))
	verifyReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(verifyReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/verify-email, got %d", resp.StatusCode)
	}

	refreshAfterVerify := httptest.NewRequest(http.MethodPost, "/api/refresh", nil)
	refreshAfterVerify.AddCookie(unverifiedRefreshCookie)
	resp, _ = app.Test(refreshAfterVerify)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/refresh after verify, got %d", resp.StatusCode)
	}
	verifiedAccessCookie := mustCookie(t, resp, "crochetee_access_token")

	// 6. Verified user CAN create projects -> 201 Created
	createReq2 := httptest.NewRequest(http.MethodPost, "/api/projects", bytes.NewBufferString(projBody))
	createReq2.AddCookie(verifiedAccessCookie)
	createReq2.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(createReq2)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for verified POST /api/projects, got %d", resp.StatusCode)
	}

	// 7. Forgot password & reset password
	forgotReq := httptest.NewRequest(http.MethodPost, "/api/forgot-password", strings.NewReader(`{"email":"bunny@yarn.shop"}`))
	forgotReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(forgotReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/forgot-password, got %d", resp.StatusCode)
	}

	resetReq := httptest.NewRequest(http.MethodPost, "/api/reset-password", strings.NewReader(`{"token":"`+mailer.resetToken+`","newPassword":"Newpassword999!"}`))
	resetReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(resetReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/reset-password, got %d", resp.StatusCode)
	}

	// 8. Login succeeds with new password and issues HttpOnly SameSite=Strict cookies
	loginNewReq := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"bunny","password":"Newpassword999!"}`))
	loginNewReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(loginNewReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on login with new password, got %d", resp.StatusCode)
	}
	var tokenEnv struct {
		Status bool           `json:"status"`
		Data   map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokenEnv)
	tokenResp := tokenEnv.Data
	if !tokenEnv.Status || tokenResp["tokenType"] != "Cookie" || tokenResp["jti"] == "" {
		t.Fatalf("expected status=true, tokenType=Cookie, and jti, got %+v", tokenEnv)
	}
	accessCookie := mustCookie(t, resp, "crochetee_access_token")
	refreshCookie := mustCookie(t, resp, "crochetee_refresh_token")

	// 9. HttpOnly access cookie works on /api/me and /api/change-password
	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meReq.AddCookie(accessCookie)
	resp, _ = app.Test(meReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/me with HttpOnly cookie, got %d", resp.StatusCode)
	}

	badPwdReq := httptest.NewRequest(http.MethodPost, "/api/change-password", strings.NewReader(`{"currentPassword":"wrongpass","newPassword":"Changedpass123!"}`))
	badPwdReq.AddCookie(accessCookie)
	badPwdReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(badPwdReq)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong currentPassword on /api/change-password, got %d", resp.StatusCode)
	}

	goodPwdReq := httptest.NewRequest(http.MethodPost, "/api/change-password", strings.NewReader(`{"currentPassword":"Newpassword999!","newPassword":"Changedpass123!"}`))
	goodPwdReq.AddCookie(accessCookie)
	goodPwdReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(goodPwdReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/change-password, got %d", resp.StatusCode)
	}

	// 10. Password change revokes prior refresh tokens; re-login + refresh rotates cookies
	staleRefReq := httptest.NewRequest(http.MethodPost, "/api/refresh", nil)
	staleRefReq.AddCookie(refreshCookie)
	resp, _ = app.Test(staleRefReq)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/refresh with revoked token after change-password, got %d", resp.StatusCode)
	}

	reloginReq := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"bunny","password":"Changedpass123!"}`))
	reloginReq.Header.Set("Content-Type", "application/json")
	resp, _ = app.Test(reloginReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on re-login with changed password, got %d", resp.StatusCode)
	}
	var reloginEnv struct {
		Status bool           `json:"status"`
		Data   map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reloginEnv)
	tokenResp = reloginEnv.Data
	refreshCookie = mustCookie(t, resp, "crochetee_refresh_token")

	refReq := httptest.NewRequest(http.MethodPost, "/api/refresh", nil)
	refReq.AddCookie(refreshCookie)
	resp, _ = app.Test(refReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/refresh, got %d", resp.StatusCode)
	}
	var rotatedEnv struct {
		Status bool           `json:"status"`
		Data   map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&rotatedEnv)
	rotatedAccessCookie := mustCookie(t, resp, "crochetee_access_token")
	rotatedRefreshCookie := mustCookie(t, resp, "crochetee_refresh_token")
	if !rotatedEnv.Status || rotatedEnv.Data["jti"] == tokenResp["jti"] {
		t.Fatalf("expected new jti on refresh, got %+v", rotatedEnv)
	}

	// 11. Logout revokes jti, clears cookies, and rejects subsequent /api/me
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	logoutReq.AddCookie(rotatedAccessCookie)
	logoutReq.AddCookie(rotatedRefreshCookie)
	resp, _ = app.Test(logoutReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/logout, got %d", resp.StatusCode)
	}
	clearedAccess := mustCookie(t, resp, "crochetee_access_token")
	if clearedAccess.MaxAge >= 0 || clearedAccess.Value != "" {
		t.Fatalf("expected cleared access cookie on logout, got %+v", clearedAccess)
	}

	meAfterLogout := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meAfterLogout.AddCookie(rotatedAccessCookie)
	resp, _ = app.Test(meAfterLogout)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/me after logout jti revocation, got %d", resp.StatusCode)
	}
}

func TestAuthEndpointsStrictRateLimit(t *testing.T) {
	userRepo := newMemUserRepo()
	mailer := &memEmailSender{}
	accUC := usecase.NewAccountUsecaseWithJWTSecret(userRepo, userRepo, mailer, memHasher{}, nil, "test-jwt-secret-at-least-32-characters", userRepo)
	userMod := usermodule.NewModuleFromAccountUsecase(accUC)

	app := fiber.New()
	userMod.RegisterRoutes(app)

	for i := range 10 {
		body := `{"identifier":"nobody-` + string(rune('a'+i)) + `","password":"wrong"}`
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("attempt %d err=%v", i+1, err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	req11 := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"nobody","password":"wrong"}`))
	req11.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req11)
	if err != nil {
		t.Fatalf("attempt 11 err=%v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 11th unauthenticated auth request, got %d", resp.StatusCode)
	}
}

func TestEULARoutesRateLimitedAndAccountLockoutHTTP(t *testing.T) {
	userRepo := newMemUserRepo()
	mailer := &memEmailSender{}
	accUC := usecase.NewAccountUsecaseWithJWTSecret(userRepo, userRepo, mailer, memHasher{}, nil, "test-jwt-secret-at-least-32-characters", userRepo)
	// High IP rate limit so we specifically verify per-account lockout at 5th attempt & EULA rate-limit headers
	userMod := usermodule.NewModuleFromAccountUsecase(accUC, middleware.NewRateLimiter(middleware.RateLimitConfig{
		AuthenticatedLimit:   120,
		UnauthenticatedLimit: 50,
		Window:               time.Minute,
	}))

	app := fiber.New()
	userMod.RegisterRoutes(app)

	for _, path := range []string{"/api/eula", "/api/eula/versions", "/api/eula/compare?from=" + domain.CurrentEULAVersion} {
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, path, nil))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%v err=%v", path, resp.StatusCode, err)
		}
		if resp.Header.Get("X-RateLimit-Limit") == "" {
			t.Fatalf("expected X-RateLimit-Limit header on %s", path)
		}
	}

	// 4 failed login attempts return 401; 5th triggers per-account lockout -> 429
	for i := range 4 {
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"target@yarn.shop","password":"Wrong1!pass"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, _ := app.Test(req)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, resp.StatusCode)
		}
	}
	req5 := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"identifier":"target@yarn.shop","password":"Wrong1!pass"}`))
	req5.Header.Set("Content-Type", "application/json")
	resp5, _ := app.Test(req5)
	if resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 5th failed login attempt for account, got %d", resp5.StatusCode)
	}
}

func mustCookie(t *testing.T, resp *http.Response, name string) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == name {
			if !c.HttpOnly {
				t.Fatalf("expected cookie %s to be HttpOnly", name)
			}
			if c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("expected cookie %s to have SameSite=Strict, got %v", name, c.SameSite)
			}
			return c
		}
	}
	t.Fatalf("cookie %s not found in Set-Cookie headers", name)
	return nil
}
