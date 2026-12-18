package http

import (
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
	"crochetee/backend/internal/platform/observability"
)

type CookieConfig struct {
	Domain string
	Secure bool
}

type Handler struct {
	authUsecase             usecase.AuthUsecase
	accountUsecase          usecase.AccountUsecase
	authMiddleware          fiber.Handler
	rateLimitMiddleware     fiber.Handler
	readRateLimitMiddleware fiber.Handler
	cookieCfg               CookieConfig
}

func NewHandler(
	authMiddleware fiber.Handler,
	authUsecase usecase.AuthUsecase,
	accountUsecase usecase.AccountUsecase,
	rateLimitMiddleware ...fiber.Handler,
) *Handler {
	return NewHandlerWithCookieConfig(authMiddleware, authUsecase, accountUsecase, CookieConfig{}, rateLimitMiddleware...)
}

func NewHandlerWithCookieConfig(
	authMiddleware fiber.Handler,
	authUsecase usecase.AuthUsecase,
	accountUsecase usecase.AccountUsecase,
	cookieCfg CookieConfig,
	rateLimitMiddleware ...fiber.Handler,
) *Handler {
	rlMW := func(c fiber.Ctx) error { return c.Next() }
	if len(rateLimitMiddleware) > 0 && rateLimitMiddleware[0] != nil {
		rlMW = rateLimitMiddleware[0]
	}
	readRLMW := rlMW
	if len(rateLimitMiddleware) > 1 && rateLimitMiddleware[1] != nil {
		readRLMW = rateLimitMiddleware[1]
	}
	return &Handler{
		authUsecase:             authUsecase,
		accountUsecase:          accountUsecase,
		authMiddleware:          authMiddleware,
		rateLimitMiddleware:     rlMW,
		readRateLimitMiddleware: readRLMW,
		cookieCfg:               cookieCfg,
	}
}

func (h *Handler) RegisterRoutes(app *fiber.App) {
	// Public EULA document & version comparison endpoints: rate-limited per client IP
	app.Get("/api/eula", h.readRateLimitMiddleware, h.GetEULA)
	app.Get("/api/eula/versions", h.readRateLimitMiddleware, h.ListEULAVersions)
	app.Get("/api/eula/compare", h.readRateLimitMiddleware, h.CompareEULA)

	// Unauthenticated endpoints: rate-limited per client IP
	app.Post("/api/login", h.rateLimitMiddleware, h.Login)
	app.Post("/api/register", h.rateLimitMiddleware, h.Register)
	app.Post("/api/refresh", h.rateLimitMiddleware, h.Refresh)
	app.Post("/api/verify-email", h.rateLimitMiddleware, h.VerifyEmail)
	app.Post("/api/resend-verification", h.rateLimitMiddleware, h.ResendVerification)
	app.Post("/api/forgot-password", h.rateLimitMiddleware, h.ForgotPassword)
	app.Post("/api/reset-password", h.rateLimitMiddleware, h.ResetPassword)

	// Authenticated endpoints: rate-limited per user ID inside authMiddleware
	app.Post("/api/logout", h.authMiddleware, h.Logout)
	app.Get("/api/me", h.authMiddleware, h.Me)
	app.Post("/api/change-password", h.authMiddleware, h.ChangePassword)
	app.Post("/api/eula/accept", h.authMiddleware, h.AcceptEULA)
}

type registerRequest struct {
	Username     string `json:"username"`
	Email        string `json:"email"`
	Password     string `json:"password"`
	EULAAccepted bool   `json:"eulaAccepted"`
	EULAVersion  string `json:"eulaVersion"`
}

type acceptEULARequest struct {
	EULAVersion string `json:"eulaVersion"`
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Username   string `json:"username"`
	Email      string `json:"email"`
	Password   string `json:"password"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type verifyEmailRequest struct {
	Token string `json:"token"`
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type refreshRequest struct {
	RefreshToken string `json:"refreshToken"`
}

func buildFeatureFlags(verified bool) fiber.Map {
	return fiber.Map{
		"canViewProjects":   true,
		"canCreateProjects": verified,
		"canUpdateProjects": verified,
		"canDeleteProjects": verified,
	}
}

func buildUserPayload(u *domain.User, activeEULAVersion ...string) fiber.Map {
	targetVer := domain.CurrentEULAVersion
	if len(activeEULAVersion) > 0 && activeEULAVersion[0] != "" {
		targetVer = activeEULAVersion[0]
	}
	return fiber.Map{
		"id":              u.ID,
		"username":        u.Username,
		"email":           u.Email,
		"emailVerified":   u.EmailVerified,
		"limitedAccess":   !u.EmailVerified,
		"eulaVersion":     u.EULAVersion,
		"eulaAcceptedAt":  u.EULAAcceptedAt,
		"needsEulaUpdate": u.EULAVersion != targetVer,
		"createdAt":       u.CreatedAt,
		"features":        buildFeatureFlags(u.EmailVerified),
	}
}

func (h *Handler) Login(c fiber.Ctx) error {
	ctx, span := observability.StartSpan(c.Context(), "handler.login")
	defer span.End()
	c.SetContext(ctx)

	var req loginRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	username := strings.TrimSpace(req.Identifier)
	if username == "" {
		username = strings.TrimSpace(req.Email)
	}
	if username == "" {
		username = strings.TrimSpace(req.Username)
	}
	password := req.Password

	user, err := h.authUsecase.Authenticate(c.Context(), username, password)
	if err != nil {
		if errors.Is(err, domain.ErrTooManyAttempts) {
			return middleware.HTTPErrorWithCode(
				c,
				fiber.StatusTooManyRequests,
				middleware.ErrCodeRateLimitExceeded,
				err,
				nil,
			)
		}
		if errors.Is(err, domain.ErrUnauthorized) {
			return middleware.HTTPErrorWithCode(
				c,
				fiber.StatusUnauthorized,
				middleware.ErrCodeInvalidCredentials,
				errors.New("invalid username/email or password"),
				nil,
			)
		}
		return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
	}

	middleware.SetCurrentUser(c, user.ID, user.Username)
	middleware.SetCurrentUserVerified(c, user.EmailVerified)

	if h.accountUsecase != nil {
		pair, err := h.accountUsecase.IssueTokenPair(c.Context(), user)
		if err != nil {
			return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
		}
		h.setAuthCookies(c, pair)
		return middleware.HTTPSuccess(c, fiber.StatusOK, "login successful", fiber.Map{
			"tokenType":       "Cookie",
			"expiresIn":       pair.ExpiresIn,
			"jti":             pair.JTI,
			"id":              user.ID,
			"username":        user.Username,
			"email":           user.Email,
			"emailVerified":   user.EmailVerified,
			"limitedAccess":   !user.EmailVerified,
			"eulaVersion":     user.EULAVersion,
			"eulaAcceptedAt":  user.EULAAcceptedAt,
			"needsEulaUpdate": user.EULAVersion != pair.ActiveEULAVersion,
			"createdAt":       user.CreatedAt,
			"features":        buildFeatureFlags(user.EmailVerified),
		})
	}

	return middleware.HTTPSuccess(c, fiber.StatusOK, "login successful", buildUserPayload(user))
}

func (h *Handler) Refresh(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("refresh unavailable"))
	}
	rawRefresh := strings.TrimSpace(c.Cookies(RefreshTokenCookieName))
	if rawRefresh == "" && len(c.Body()) > 0 {
		var req refreshRequest
		if ok, err := middleware.BindJSON(c, &req); !ok {
			return err
		}
		rawRefresh = strings.TrimSpace(req.RefreshToken)
	}
	if rawRefresh == "" {
		h.clearAuthCookies(c)
		return mapAccountError(c, domain.ErrUnauthorized)
	}
	pair, err := h.accountUsecase.RefreshSession(c.Context(), rawRefresh)
	if err != nil {
		h.clearAuthCookies(c)
		return mapAccountError(c, err)
	}
	h.setAuthCookies(c, pair)
	return middleware.HTTPSuccess(c, fiber.StatusOK, "session refreshed", fiber.Map{
		"tokenType":       "Cookie",
		"expiresIn":       pair.ExpiresIn,
		"jti":             pair.JTI,
		"id":              pair.User.ID,
		"username":        pair.User.Username,
		"email":           pair.User.Email,
		"emailVerified":   pair.User.EmailVerified,
		"limitedAccess":   !pair.User.EmailVerified,
		"eulaVersion":     pair.User.EULAVersion,
		"eulaAcceptedAt":  pair.User.EULAAcceptedAt,
		"needsEulaUpdate": pair.User.EULAVersion != pair.ActiveEULAVersion,
		"createdAt":       pair.User.CreatedAt,
		"features":        buildFeatureFlags(pair.User.EmailVerified),
	})
}

func (h *Handler) Logout(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		h.clearAuthCookies(c)
		return middleware.HTTPSuccess(c, fiber.StatusOK, "logged out", nil)
	}
	userID, _ := middleware.CurrentUserID(c)
	jti, exp := middleware.CurrentTokenMeta(c)

	rawRefresh := strings.TrimSpace(c.Cookies(RefreshTokenCookieName))
	if rawRefresh == "" && len(c.Body()) > 0 {
		var req refreshRequest
		_ = c.Bind().Body(&req)
		rawRefresh = strings.TrimSpace(req.RefreshToken)
	}
	if err := h.accountUsecase.Logout(c.Context(), userID, jti, exp, rawRefresh); err != nil {
		return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
	}
	h.clearAuthCookies(c)
	return middleware.HTTPSuccess(c, fiber.StatusOK, "logged out successfully", nil)
}

func (h *Handler) isCookieSecure(c fiber.Ctx) bool {
	return h.cookieCfg.Secure ||
		c.Protocol() == "https" ||
		strings.EqualFold(c.Get("X-Forwarded-Proto"), "https")
}

func (h *Handler) setAuthCookies(c fiber.Ctx, pair *domain.TokenPair) {
	if pair == nil {
		return
	}
	secure := h.isCookieSecure(c)
	now := time.Now().UTC()
	accessTTL := time.Duration(pair.ExpiresIn) * time.Second
	if accessTTL <= 0 {
		accessTTL = 15 * time.Minute
	}
	c.Cookie(&fiber.Cookie{
		Name:     AccessTokenCookieName,
		Value:    pair.AccessToken,
		Path:     "/",
		Domain:   h.cookieCfg.Domain,
		Expires:  now.Add(accessTTL),
		MaxAge:   int(accessTTL.Seconds()),
		Secure:   secure,
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteStrictMode,
	})
	refreshTTL := 7 * 24 * time.Hour
	c.Cookie(&fiber.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    pair.RefreshToken,
		Path:     "/api",
		Domain:   h.cookieCfg.Domain,
		Expires:  now.Add(refreshTTL),
		MaxAge:   int(refreshTTL.Seconds()),
		Secure:   secure,
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteStrictMode,
	})
}

func (h *Handler) clearAuthCookies(c fiber.Ctx) {
	secure := h.isCookieSecure(c)
	expired := time.Unix(0, 0).UTC()
	c.Cookie(&fiber.Cookie{
		Name:     AccessTokenCookieName,
		Value:    "",
		Path:     "/",
		Domain:   h.cookieCfg.Domain,
		Expires:  expired,
		MaxAge:   -1,
		Secure:   secure,
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteStrictMode,
	})
	c.Cookie(&fiber.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    "",
		Path:     "/api",
		Domain:   h.cookieCfg.Domain,
		Expires:  expired,
		MaxAge:   -1,
		Secure:   secure,
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteStrictMode,
	})
}

func (h *Handler) GetEULA(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("eula unavailable"))
	}
	doc, err := h.accountUsecase.GetActiveEULA(c.Context())
	if err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "eula fetched", doc)
}

func (h *Handler) ListEULAVersions(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("eula versions unavailable"))
	}
	versions, err := h.accountUsecase.ListEULAVersions(c.Context())
	if err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "eula versions fetched", versions)
}

func (h *Handler) CompareEULA(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("eula comparison unavailable"))
	}
	fromVer := strings.TrimSpace(c.Query("from"))
	toVer := strings.TrimSpace(c.Query("to"))
	comparison, err := h.accountUsecase.CompareEULA(c.Context(), fromVer, toVer)
	if err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "eula comparison fetched", comparison)
}

func (h *Handler) AcceptEULA(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("eula acceptance unavailable"))
	}
	userID, _ := middleware.CurrentUserID(c)
	var req acceptEULARequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	user, err := h.accountUsecase.AcceptEULA(
		c.Context(),
		userID,
		req.EULAVersion,
		strings.Clone(c.IP()),
		strings.Clone(c.Get(fiber.HeaderUserAgent)),
	)
	if err != nil {
		return mapAccountError(c, err)
	}
	activeVer := user.EULAVersion
	if active, err := h.accountUsecase.GetActiveEULA(c.Context()); err == nil && active != nil {
		activeVer = active.Version
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "eula accepted", buildUserPayload(user, activeVer))
}

func (h *Handler) Register(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("registration unavailable"))
	}

	var req registerRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}

	user, err := h.accountUsecase.Register(c.Context(), usecase.RegisterInput{
		Username:     req.Username,
		Email:        req.Email,
		Password:     req.Password,
		EULAAccepted: req.EULAAccepted,
		EULAVersion:  req.EULAVersion,
		IPAddress:    strings.Clone(c.IP()),
		UserAgent:    strings.Clone(c.Get(fiber.HeaderUserAgent)),
	})
	if err != nil {
		return mapAccountError(c, err)
	}

	return middleware.HTTPSuccess(
		c,
		fiber.StatusCreated,
		"registration successful; please check your email to verify your account",
		fiber.Map{"user": buildUserPayload(user)},
	)
}

func (h *Handler) VerifyEmail(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("email verification unavailable"))
	}

	token := strings.TrimSpace(c.Query("token"))
	if token == "" && len(c.Body()) > 0 {
		var req verifyEmailRequest
		if ok, err := middleware.BindJSON(c, &req); !ok {
			return err
		}
		token = req.Token
	}

	if err := h.accountUsecase.VerifyEmail(c.Context(), token); err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "email verified successfully", fiber.Map{
		"emailVerified": true,
	})
}

func (h *Handler) ResendVerification(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("email verification unavailable"))
	}

	var req emailRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	if err := h.accountUsecase.ResendVerification(c.Context(), req.Email); err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(
		c,
		fiber.StatusOK,
		"if the account exists and is unverified, a verification email has been sent",
		nil,
	)
}

func (h *Handler) ForgotPassword(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("password reset unavailable"))
	}

	var req emailRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	if err := h.accountUsecase.ForgotPassword(c.Context(), req.Email); err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(
		c,
		fiber.StatusOK,
		"if the email exists, a password reset link has been sent",
		nil,
	)
}

func (h *Handler) ResetPassword(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("password reset unavailable"))
	}

	var req resetPasswordRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	if err := h.accountUsecase.ResetPassword(c.Context(), req.Token, req.NewPassword); err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "password reset successfully", nil)
}

func (h *Handler) ChangePassword(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("password change unavailable"))
	}
	userID, _ := middleware.CurrentUserID(c)

	var req changePasswordRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	if err := h.accountUsecase.ChangePassword(c.Context(), userID, req.CurrentPassword, req.NewPassword); err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "password updated successfully", nil)
}

func (h *Handler) Me(c fiber.Ctx) error {
	userID, _ := middleware.CurrentUserID(c)
	username := middleware.CurrentUsername(c)
	verified := middleware.IsCurrentUserVerified(c)

	if h.accountUsecase != nil {
		if user, err := h.accountUsecase.GetProfile(c.Context(), userID); err == nil {
			activeVer := domain.CurrentEULAVersion
			if active, err := h.accountUsecase.GetActiveEULA(c.Context()); err == nil && active != nil {
				activeVer = active.Version
			}
			return middleware.HTTPSuccess(c, fiber.StatusOK, "profile fetched", buildUserPayload(user, activeVer))
		}
	}

	return middleware.HTTPSuccess(c, fiber.StatusOK, "profile fetched", fiber.Map{
		"id":            userID,
		"username":      username,
		"emailVerified": verified,
		"limitedAccess": !verified,
		"features":      buildFeatureFlags(verified),
	})
}

func mapAccountError(c fiber.Ctx, err error) error {
	if errors.Is(err, domain.ErrEULANotFound) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusNotFound, middleware.ErrCodeNotFound, err, nil)
	}
	if errors.Is(err, domain.ErrEULARequired) || errors.Is(err, domain.ErrEULAVersionMismatch) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusBadRequest, middleware.ErrCodeEULARequired, err, nil)
	}
	if errors.Is(err, domain.ErrConflict) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusConflict, middleware.ErrCodeConflict, err, nil)
	}
	if errors.Is(err, domain.ErrInvalidToken) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusBadRequest, middleware.ErrCodeInvalidToken, err, nil)
	}
	if errors.Is(err, domain.ErrUnauthorized) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusUnauthorized, middleware.ErrCodeUnauthorized, err, nil)
	}
	var badReqErr *usecase.BadRequestError
	if errors.As(err, &badReqErr) {
		return middleware.HTTPErrorWithCode(c, fiber.StatusBadRequest, middleware.ErrCodeValidation, badReqErr.Err, nil)
	}
	return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
}
