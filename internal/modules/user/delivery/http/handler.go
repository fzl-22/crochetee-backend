package http

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"

	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/modules/user/usecase"
	"crochetee/backend/internal/platform/httpserver/middleware"
	"crochetee/backend/internal/platform/observability"
)

type Handler struct {
	authUsecase         usecase.AuthUsecase
	accountUsecase      usecase.AccountUsecase
	authMiddleware      fiber.Handler
	rateLimitMiddleware fiber.Handler
}

func NewHandler(
	authMiddleware fiber.Handler,
	authUsecase usecase.AuthUsecase,
	accountUsecase usecase.AccountUsecase,
	rateLimitMiddleware ...fiber.Handler,
) *Handler {
	rlMW := func(c fiber.Ctx) error { return c.Next() }
	if len(rateLimitMiddleware) > 0 && rateLimitMiddleware[0] != nil {
		rlMW = rateLimitMiddleware[0]
	}
	return &Handler{
		authUsecase:         authUsecase,
		accountUsecase:      accountUsecase,
		authMiddleware:      authMiddleware,
		rateLimitMiddleware: rlMW,
	}
}

func (h *Handler) RegisterRoutes(app *fiber.App) {
	// Unauthenticated endpoints: rate-limited per client IP
	app.Post("/api/login", h.rateLimitMiddleware, h.Login)
	app.Post("/api/register", h.rateLimitMiddleware, h.Register)
	app.Post("/api/refresh", h.rateLimitMiddleware, h.Refresh)
	app.Post("/api/verify-email", h.rateLimitMiddleware, h.VerifyEmail)
	app.Get("/api/verify-email", h.rateLimitMiddleware, h.VerifyEmail)
	app.Post("/api/resend-verification", h.rateLimitMiddleware, h.ResendVerification)
	app.Post("/api/forgot-password", h.rateLimitMiddleware, h.ForgotPassword)
	app.Post("/api/reset-password", h.rateLimitMiddleware, h.ResetPassword)

	// Authenticated endpoints: rate-limited per user ID inside authMiddleware
	app.Post("/api/logout", h.authMiddleware, h.Logout)
	app.Get("/api/me", h.authMiddleware, h.Me)
}

type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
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

func buildUserPayload(u *domain.User) fiber.Map {
	return fiber.Map{
		"id":            u.ID,
		"username":      u.Username,
		"email":         u.Email,
		"emailVerified": u.EmailVerified,
		"limitedAccess": !u.EmailVerified,
		"features":      buildFeatureFlags(u.EmailVerified),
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
		return middleware.HTTPSuccess(c, fiber.StatusOK, "login successful", fiber.Map{
			"accessToken":   pair.AccessToken,
			"refreshToken":  pair.RefreshToken,
			"tokenType":     "Bearer",
			"expiresIn":     pair.ExpiresIn,
			"jti":           pair.JTI,
			"id":            user.ID,
			"username":      user.Username,
			"email":         user.Email,
			"emailVerified": user.EmailVerified,
			"limitedAccess": !user.EmailVerified,
			"features":      buildFeatureFlags(user.EmailVerified),
		})
	}

	return middleware.HTTPSuccess(c, fiber.StatusOK, "login successful", buildUserPayload(user))
}

func (h *Handler) Refresh(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("refresh unavailable"))
	}
	var req refreshRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}
	pair, err := h.accountUsecase.RefreshSession(c.Context(), req.RefreshToken)
	if err != nil {
		return mapAccountError(c, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "session refreshed", fiber.Map{
		"accessToken":   pair.AccessToken,
		"refreshToken":  pair.RefreshToken,
		"tokenType":     "Bearer",
		"expiresIn":     pair.ExpiresIn,
		"jti":           pair.JTI,
		"id":            pair.User.ID,
		"username":      pair.User.Username,
		"email":         pair.User.Email,
		"emailVerified": pair.User.EmailVerified,
		"limitedAccess": !pair.User.EmailVerified,
		"features":      buildFeatureFlags(pair.User.EmailVerified),
	})
}

func (h *Handler) Logout(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPSuccess(c, fiber.StatusOK, "logged out", nil)
	}
	userID, _ := middleware.CurrentUserID(c)
	jti, exp := middleware.CurrentTokenMeta(c)

	var req refreshRequest
	if len(c.Body()) > 0 {
		_ = c.Bind().Body(&req)
	}
	if err := h.accountUsecase.Logout(c.Context(), userID, jti, exp, req.RefreshToken); err != nil {
		return middleware.HTTPError(c, fiber.StatusInternalServerError, err)
	}
	return middleware.HTTPSuccess(c, fiber.StatusOK, "logged out successfully", nil)
}

func (h *Handler) Register(c fiber.Ctx) error {
	if h.accountUsecase == nil {
		return middleware.HTTPError(c, fiber.StatusNotImplemented, errors.New("registration unavailable"))
	}

	var req registerRequest
	if ok, err := middleware.BindJSON(c, &req); !ok {
		return err
	}

	user, err := h.accountUsecase.Register(c.Context(), req.Username, req.Email, req.Password)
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

func (h *Handler) Me(c fiber.Ctx) error {
	userID, _ := middleware.CurrentUserID(c)
	username := middleware.CurrentUsername(c)
	verified := middleware.IsCurrentUserVerified(c)

	if h.accountUsecase != nil {
		if user, err := h.accountUsecase.GetProfile(c.Context(), userID); err == nil {
			return middleware.HTTPSuccess(c, fiber.StatusOK, "profile fetched", buildUserPayload(user))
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
