package usecase

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/platform/security"
)

type AuthUsecase interface {
	Authenticate(ctx context.Context, usernameOrEmail, password string) (*domain.User, error)
}

type RegisterInput struct {
	Username     string
	Email        string
	Password     string
	EULAAccepted bool
	EULAVersion  string
	IPAddress    string
	UserAgent    string
}

type AccountUsecase interface {
	AuthUsecase
	Register(ctx context.Context, input RegisterInput) (*domain.User, error)
	AcceptEULA(ctx context.Context, userID uuid.UUID, version, ipAddress, userAgent string) (*domain.User, error)
	GetActiveEULA(ctx context.Context) (*domain.EULADocument, error)
	ListEULAVersions(ctx context.Context) ([]domain.EULADocument, error)
	CompareEULA(ctx context.Context, fromVersion, toVersion string) (*domain.EULAComparison, error)
	VerifyEmail(ctx context.Context, rawToken string) error
	ResendVerification(ctx context.Context, email string) error
	ForgotPassword(ctx context.Context, email string) error
	ResetPassword(ctx context.Context, rawToken, newPassword string) error
	ChangePassword(ctx context.Context, userID uuid.UUID, currentPassword, newPassword string) error
	GetProfile(ctx context.Context, userID uuid.UUID) (*domain.User, error)
	IssueTokenPair(ctx context.Context, user *domain.User) (*domain.TokenPair, error)
	RefreshSession(ctx context.Context, rawRefreshToken string) (*domain.TokenPair, error)
	Logout(ctx context.Context, userID uuid.UUID, jti string, expiresAtUnix int64, rawRefreshToken string) error
	ValidateAccessToken(ctx context.Context, accessToken string) (*security.AccessClaims, error)
}

type BadRequestError struct {
	Err error
}

func (e *BadRequestError) Error() string {
	return e.Err.Error()
}

func (e *BadRequestError) Unwrap() error {
	return e.Err
}

type authUsecase struct {
	userRepo        domain.UserRepository
	tokenRepo       domain.UserTokenRepository
	refreshRepo     domain.RefreshTokenRepository
	eulaRepo        domain.EULARepository
	emailSender     domain.EmailSender
	hasher          domain.PasswordHasher
	jwtManager      *security.JWTManager
	refreshTokenTTL time.Duration
	loginGuard      *loginAttemptGuard
	logger          *slog.Logger
}

// NewAuthUsecase keeps backwards compatibility for Authenticate-only wiring.
func NewAuthUsecase(
	userRepo domain.UserRepository,
	hasher domain.PasswordHasher,
	logger *slog.Logger,
) AuthUsecase {
	return &authUsecase{
		userRepo:   userRepo,
		hasher:     hasher,
		loginGuard: newLoginAttemptGuard(DefaultMaxFailedLoginAttempts, DefaultLoginLockoutWindow, DefaultLoginLockoutDuration, nil),
		logger:     logger,
	}
}

func NewAccountUsecase(
	userRepo domain.UserRepository,
	tokenRepo domain.UserTokenRepository,
	emailSender domain.EmailSender,
	hasher domain.PasswordHasher,
	logger *slog.Logger,
	refreshRepo ...domain.RefreshTokenRepository,
) AccountUsecase {
	return NewAccountUsecaseWithJWTSecret(userRepo, tokenRepo, emailSender, hasher, logger, "", refreshRepo...)
}

func NewAccountUsecaseWithJWTSecret(
	userRepo domain.UserRepository,
	tokenRepo domain.UserTokenRepository,
	emailSender domain.EmailSender,
	hasher domain.PasswordHasher,
	logger *slog.Logger,
	jwtSecret string,
	refreshRepo ...domain.RefreshTokenRepository,
) AccountUsecase {
	var rRepo domain.RefreshTokenRepository
	if len(refreshRepo) > 0 {
		rRepo = refreshRepo[0]
	}
	var eRepo domain.EULARepository
	if cast, ok := userRepo.(domain.EULARepository); ok {
		eRepo = cast
	}
	return &authUsecase{
		userRepo:        userRepo,
		tokenRepo:       tokenRepo,
		refreshRepo:     rRepo,
		eulaRepo:        eRepo,
		emailSender:     emailSender,
		hasher:          hasher,
		jwtManager:      security.NewJWTManager(jwtSecret, 15*time.Minute),
		refreshTokenTTL: 7 * 24 * time.Hour,
		loginGuard:      newLoginAttemptGuard(DefaultMaxFailedLoginAttempts, DefaultLoginLockoutWindow, DefaultLoginLockoutDuration, nil),
		logger:          logger,
	}
}

const (
	MinPasswordChars = 8
	MaxPasswordBytes = 72
)

// ValidatePassword enforces >= 8 characters, <= 72 UTF-8 bytes (bcrypt limit),
// no control characters, and at least one letter, number, and special character.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordChars {
		return errors.New("password must be at least 8 characters")
	}
	if len(password) > MaxPasswordBytes {
		return errors.New("password exceeds maximum allowed length")
	}
	var hasLetter, hasDigit, hasSymbol bool
	for _, r := range password {
		if unicode.IsControl(r) {
			return errors.New("password must not contain control characters")
		}
		switch {
		case unicode.IsLetter(r):
			hasLetter = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}
	if !hasLetter || !hasDigit || !hasSymbol {
		return errors.New("password must contain at least one letter, one number, and one special character")
	}
	return nil
}

func loginAttemptKeys(identifier string, user *domain.User) []string {
	keys := make([]string, 0, 4)
	if ident := strings.ToLower(strings.TrimSpace(identifier)); ident != "" {
		keys = append(keys, "ident:"+ident)
	}
	if user != nil {
		if user.ID != uuid.Nil {
			keys = append(keys, "user:"+user.ID.String())
		}
		if u := strings.ToLower(strings.TrimSpace(user.Username)); u != "" {
			keys = append(keys, "ident:"+u)
		}
		if e := strings.ToLower(strings.TrimSpace(user.Email)); e != "" {
			keys = append(keys, "ident:"+e)
		}
	}
	return keys
}

func (u *authUsecase) Authenticate(ctx context.Context, usernameOrEmail, password string) (*domain.User, error) {
	identifier := strings.TrimSpace(usernameOrEmail)
	if identifier == "" || password == "" {
		return nil, domain.ErrUnauthorized
	}

	identKey := "ident:" + strings.ToLower(identifier)
	if u.loginGuard != nil && u.loginGuard.IsLocked(identKey) {
		return nil, domain.ErrTooManyAttempts
	}

	var (
		user *domain.User
		err  error
	)
	if strings.Contains(identifier, "@") {
		user, err = u.userRepo.GetByEmail(ctx, identifier)
	} else {
		user, err = u.userRepo.GetByUsername(ctx, identifier)
	}
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			if u.loginGuard != nil && u.loginGuard.RecordFailure(identKey) {
				return nil, domain.ErrTooManyAttempts
			}
			return nil, domain.ErrUnauthorized
		}
		return nil, fmt.Errorf("failed to fetch user: %w", err)
	}

	keys := loginAttemptKeys(identifier, user)
	if u.loginGuard != nil && u.loginGuard.IsLocked(keys...) {
		return nil, domain.ErrTooManyAttempts
	}

	ok, err := u.hasher.Compare(ctx, password, user.PasswordHash)
	if err != nil {
		if u.logger != nil {
			u.logger.ErrorContext(ctx, "error validating password", slog.String("user", identifier), slog.Any("error", err))
		}
		return nil, fmt.Errorf("Internal Server Error: %w", err)
	}
	if !ok {
		if u.loginGuard != nil && u.loginGuard.RecordFailure(keys...) {
			return nil, domain.ErrTooManyAttempts
		}
		return nil, domain.ErrUnauthorized
	}

	if u.loginGuard != nil {
		u.loginGuard.Reset(keys...)
	}
	return user, nil
}

func (u *authUsecase) GetActiveEULA(ctx context.Context) (*domain.EULADocument, error) {
	if u.eulaRepo == nil {
		return nil, domain.ErrEULANotFound
	}
	return u.eulaRepo.GetActiveEULA(ctx)
}

func (u *authUsecase) ListEULAVersions(ctx context.Context) ([]domain.EULADocument, error) {
	if u.eulaRepo == nil {
		return nil, domain.ErrEULANotFound
	}
	return u.eulaRepo.ListEULAVersions(ctx)
}

func (u *authUsecase) CompareEULA(ctx context.Context, fromVersion, toVersion string) (*domain.EULAComparison, error) {
	if u.eulaRepo == nil {
		return nil, domain.ErrEULANotFound
	}
	cleanFrom := strings.TrimSpace(fromVersion)
	if cleanFrom == "" {
		return nil, &BadRequestError{Err: errors.New("from version is required")}
	}
	fromDoc, err := u.eulaRepo.GetEULAByVersion(ctx, cleanFrom)
	if err != nil {
		return nil, err
	}

	cleanTo := strings.TrimSpace(toVersion)
	var toDoc *domain.EULADocument
	if cleanTo == "" {
		toDoc, err = u.GetActiveEULA(ctx)
	} else {
		toDoc, err = u.eulaRepo.GetEULAByVersion(ctx, cleanTo)
	}
	if err != nil {
		return nil, err
	}

	diff := domain.ComputeEULADiff(*fromDoc, *toDoc)
	return &diff, nil
}

func (u *authUsecase) Register(ctx context.Context, input RegisterInput) (*domain.User, error) {
	if !input.EULAAccepted {
		return nil, &BadRequestError{Err: domain.ErrEULARequired}
	}
	activeEULA, err := u.GetActiveEULA(ctx)
	if err != nil {
		return nil, err
	}
	cleanVersion := strings.TrimSpace(input.EULAVersion)
	if cleanVersion != "" && cleanVersion != activeEULA.Version {
		return nil, &BadRequestError{Err: domain.ErrEULAVersionMismatch}
	}
	if cleanVersion == "" {
		cleanVersion = activeEULA.Version
	}

	cleanUser := strings.TrimSpace(input.Username)
	cleanEmail := strings.ToLower(strings.TrimSpace(input.Email))

	if len(cleanUser) < 3 {
		return nil, &BadRequestError{Err: errors.New("username must be at least 3 characters")}
	}
	if _, err := mail.ParseAddress(cleanEmail); err != nil {
		return nil, &BadRequestError{Err: errors.New("invalid email address")}
	}
	if err := ValidatePassword(input.Password); err != nil {
		return nil, &BadRequestError{Err: err}
	}

	hash, err := u.hasher.Hash(ctx, input.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	now := time.Now().UTC()
	user := &domain.User{
		ID:             uuid.New(),
		Username:       cleanUser,
		Email:          cleanEmail,
		PasswordHash:   hash,
		EmailVerified:  false,
		EULAVersion:    cleanVersion,
		EULAAcceptedAt: &now,
	}
	if err := u.userRepo.Create(ctx, user); err != nil {
		return nil, err
	}

	if u.eulaRepo != nil {
		if err := u.eulaRepo.RecordEULAAcceptance(ctx, &domain.UserEULAAcceptance{
			ID:          uuid.New(),
			UserID:      user.ID,
			EULAVersion: cleanVersion,
			AcceptedAt:  now,
			IPAddress:   input.IPAddress,
			UserAgent:   input.UserAgent,
		}); err != nil {
			return nil, err
		}
	}

	if err := u.issueAndSendVerification(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

func (u *authUsecase) AcceptEULA(ctx context.Context, userID uuid.UUID, version, ipAddress, userAgent string) (*domain.User, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	activeEULA, err := u.GetActiveEULA(ctx)
	if err != nil {
		return nil, err
	}
	cleanVersion := strings.TrimSpace(version)
	if cleanVersion != activeEULA.Version {
		return nil, &BadRequestError{Err: domain.ErrEULAVersionMismatch}
	}

	now := time.Now().UTC()
	if u.eulaRepo != nil {
		if err := u.eulaRepo.UpdateUserEULA(ctx, userID, cleanVersion, now); err != nil {
			return nil, err
		}
		if err := u.eulaRepo.RecordEULAAcceptance(ctx, &domain.UserEULAAcceptance{
			ID:          uuid.New(),
			UserID:      userID,
			EULAVersion: cleanVersion,
			AcceptedAt:  now,
			IPAddress:   ipAddress,
			UserAgent:   userAgent,
		}); err != nil {
			return nil, err
		}
	}
	return u.userRepo.GetByID(ctx, userID)
}

func (u *authUsecase) VerifyEmail(ctx context.Context, rawToken string) error {
	if u.tokenRepo == nil {
		return errors.New("token repository not configured")
	}
	tokenHash, ok := hashRawToken(rawToken)
	if !ok {
		return &BadRequestError{Err: domain.ErrInvalidToken}
	}

	now := time.Now().UTC()
	tok, err := u.tokenRepo.FindValidToken(ctx, tokenHash, domain.TokenPurposeEmailVerify, now)
	if err != nil {
		return err
	}

	if err := u.userRepo.MarkEmailVerified(ctx, tok.UserID, now); err != nil {
		return err
	}
	return u.tokenRepo.MarkTokenUsed(ctx, tok.ID, now)
}

func (u *authUsecase) ResendVerification(ctx context.Context, email string) error {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	if cleanEmail == "" {
		return &BadRequestError{Err: errors.New("email is required")}
	}
	user, err := u.userRepo.GetByEmail(ctx, cleanEmail)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	if user.EmailVerified {
		return nil
	}
	return u.issueAndSendVerification(ctx, user)
}

func (u *authUsecase) ForgotPassword(ctx context.Context, email string) error {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	if cleanEmail == "" {
		return &BadRequestError{Err: errors.New("email is required")}
	}
	user, err := u.userRepo.GetByEmail(ctx, cleanEmail)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}

	rawToken, tokenHash, err := generateTokenPair()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if u.tokenRepo != nil {
		if err := u.tokenRepo.CreateToken(ctx, &domain.UserToken{
			ID:        uuid.New(),
			UserID:    user.ID,
			TokenHash: tokenHash,
			Purpose:   domain.TokenPurposePasswordReset,
			ExpiresAt: now.Add(1 * time.Hour),
			CreatedAt: now,
		}); err != nil {
			return err
		}
	}
	if u.emailSender != nil {
		return u.emailSender.SendPasswordResetEmail(ctx, user.Email, user.Username, rawToken)
	}
	return nil
}

func (u *authUsecase) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	if u.tokenRepo == nil {
		return errors.New("token repository not configured")
	}
	if err := ValidatePassword(newPassword); err != nil {
		return &BadRequestError{Err: err}
	}
	tokenHash, ok := hashRawToken(rawToken)
	if !ok {
		return &BadRequestError{Err: domain.ErrInvalidToken}
	}

	now := time.Now().UTC()
	tok, err := u.tokenRepo.FindValidToken(ctx, tokenHash, domain.TokenPurposePasswordReset, now)
	if err != nil {
		return err
	}

	hash, err := u.hasher.Hash(ctx, newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	if err := u.userRepo.UpdatePassword(ctx, tok.UserID, hash); err != nil {
		return err
	}
	if u.refreshRepo != nil {
		if err := u.refreshRepo.RevokeAllUserRefreshTokens(ctx, tok.UserID, now); err != nil {
			return err
		}
	}
	return u.tokenRepo.MarkTokenUsed(ctx, tok.ID, now)
}

func (u *authUsecase) ChangePassword(ctx context.Context, userID uuid.UUID, currentPassword, newPassword string) error {
	if userID == uuid.Nil {
		return domain.ErrUnauthorized
	}
	if currentPassword == "" {
		return &BadRequestError{Err: errors.New("current password is required")}
	}
	if err := ValidatePassword(newPassword); err != nil {
		return &BadRequestError{Err: err}
	}
	if newPassword == currentPassword {
		return &BadRequestError{Err: errors.New("new password must differ from current password")}
	}

	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return err
	}

	ok, err := u.hasher.Compare(ctx, currentPassword, user.PasswordHash)
	if err != nil {
		return fmt.Errorf("verify current password: %w", err)
	}
	if !ok {
		return &BadRequestError{Err: errors.New("current password is incorrect")}
	}

	hash, err := u.hasher.Hash(ctx, newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	if err := u.userRepo.UpdatePassword(ctx, userID, hash); err != nil {
		return err
	}
	if u.refreshRepo != nil {
		if err := u.refreshRepo.RevokeAllUserRefreshTokens(ctx, userID, time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (u *authUsecase) GetProfile(ctx context.Context, userID uuid.UUID) (*domain.User, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	return u.userRepo.GetByID(ctx, userID)
}

func (u *authUsecase) IssueTokenPair(ctx context.Context, user *domain.User) (*domain.TokenPair, error) {
	if user == nil || user.ID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	if u.jwtManager == nil {
		return nil, security.ErrJWTNotConfigured
	}
	if u.refreshTokenTTL <= 0 {
		u.refreshTokenTTL = 7 * 24 * time.Hour
	}

	now := time.Now().UTC()
	accessToken, jti, _, err := u.jwtManager.IssueAccessToken(user.ID, user.Username, user.EmailVerified, now)
	if err != nil {
		return nil, err
	}

	rawRefresh, refreshHash, err := generateTokenPair()
	if err != nil {
		return nil, err
	}

	if u.refreshRepo != nil {
		jtiUUID, _ := uuid.Parse(jti)
		if err := u.refreshRepo.CreateRefreshToken(ctx, &domain.RefreshToken{
			ID:        uuid.New(),
			UserID:    user.ID,
			TokenHash: refreshHash,
			AccessJTI: jtiUUID,
			ExpiresAt: now.Add(u.refreshTokenTTL),
			CreatedAt: now,
		}); err != nil {
			return nil, err
		}
	}

	activeEULA, err := u.GetActiveEULA(ctx)
	if err != nil {
		return nil, err
	}

	return &domain.TokenPair{
		AccessToken:       accessToken,
		RefreshToken:      rawRefresh,
		JTI:               jti,
		ExpiresIn:         int64(u.jwtManager.TTL().Seconds()),
		ActiveEULAVersion: activeEULA.Version,
		User:              user,
	}, nil
}

func (u *authUsecase) RefreshSession(ctx context.Context, rawRefreshToken string) (*domain.TokenPair, error) {
	if u.refreshRepo == nil {
		return nil, errors.New("refresh token repository not configured")
	}
	tokenHash, ok := hashRawToken(rawRefreshToken)
	if !ok {
		return nil, domain.ErrUnauthorized
	}

	stored, err := u.refreshRepo.FindRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidToken) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}

	now := time.Now().UTC()
	// Reuse detection: if already revoked, revoke all active refresh tokens for this user
	if stored.RevokedAt != nil {
		_ = u.refreshRepo.RevokeAllUserRefreshTokens(ctx, stored.UserID, now)
		return nil, domain.ErrUnauthorized
	}
	if !stored.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorized
	}

	user, err := u.userRepo.GetByID(ctx, stored.UserID)
	if err != nil {
		return nil, domain.ErrUnauthorized
	}

	if err := u.refreshRepo.RevokeRefreshToken(ctx, stored.ID, now); err != nil {
		return nil, err
	}
	return u.IssueTokenPair(ctx, user)
}

func (u *authUsecase) Logout(ctx context.Context, userID uuid.UUID, jti string, expiresAtUnix int64, rawRefreshToken string) error {
	if u.refreshRepo == nil {
		return nil
	}
	now := time.Now().UTC()

	if jtiUUID, err := uuid.Parse(jti); err == nil && userID != uuid.Nil {
		exp := now.Add(15 * time.Minute)
		if expiresAtUnix > 0 {
			exp = time.Unix(expiresAtUnix, 0).UTC()
		}
		if err := u.refreshRepo.RevokeJTI(ctx, jtiUUID, userID, exp); err != nil {
			return err
		}
	}

	if tokenHash, ok := hashRawToken(rawRefreshToken); ok {
		if stored, err := u.refreshRepo.FindRefreshTokenByHash(ctx, tokenHash); err == nil && stored.UserID == userID {
			if err := u.refreshRepo.RevokeRefreshToken(ctx, stored.ID, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (u *authUsecase) ValidateAccessToken(ctx context.Context, accessToken string) (*security.AccessClaims, error) {
	if u.jwtManager == nil {
		return nil, domain.ErrUnauthorized
	}
	claims, err := u.jwtManager.ParseAccessToken(accessToken, time.Now().UTC())
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	if u.refreshRepo != nil {
		if jtiUUID, err := uuid.Parse(claims.JTI); err == nil {
			revoked, err := u.refreshRepo.IsJTIRevoked(ctx, jtiUUID)
			if err != nil {
				return nil, err
			}
			if revoked {
				return nil, domain.ErrUnauthorized
			}
		}
	}
	return claims, nil
}

func (u *authUsecase) issueAndSendVerification(ctx context.Context, user *domain.User) error {
	rawToken, tokenHash, err := generateTokenPair()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if u.tokenRepo != nil {
		if err := u.tokenRepo.CreateToken(ctx, &domain.UserToken{
			ID:        uuid.New(),
			UserID:    user.ID,
			TokenHash: tokenHash,
			Purpose:   domain.TokenPurposeEmailVerify,
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		}); err != nil {
			return err
		}
	}
	if u.emailSender != nil && user.Email != "" {
		return u.emailSender.SendVerificationEmail(ctx, user.Email, user.Username, rawToken)
	}
	return nil
}

func generateTokenPair() (raw string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw = hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	hash = hex.EncodeToString(sum[:])
	return raw, hash, nil
}

func hashRawToken(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:]), true
}
