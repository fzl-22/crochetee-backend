package usecase

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"crochetee/backend/internal/modules/user/domain"
)

type stubUserRepo struct {
	users           map[string]domain.User
	tokens          map[string]domain.UserToken
	refreshTokens   map[string]domain.RefreshToken
	revokedJTIs     map[uuid.UUID]bool
	eulaAcceptances []domain.UserEULAAcceptance
	eulaDocs        map[string]domain.EULADocument
}

func newStubUserRepo() *stubUserRepo {
	v1 := domain.GetCurrentEULA()
	return &stubUserRepo{
		users:         make(map[string]domain.User),
		tokens:        make(map[string]domain.UserToken),
		refreshTokens: make(map[string]domain.RefreshToken),
		revokedJTIs:   make(map[uuid.UUID]bool),
		eulaDocs:      map[string]domain.EULADocument{v1.Version: v1},
	}
}

func (s *stubUserRepo) GetByUsername(_ context.Context, username string) (*domain.User, error) {
	u, ok := s.users[username]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &u, nil
}

func (s *stubUserRepo) GetByEmail(_ context.Context, email string) (*domain.User, error) {
	for _, u := range s.users {
		if strings.EqualFold(u.Email, email) {
			copyU := u
			return &copyU, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *stubUserRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.User, error) {
	for _, u := range s.users {
		if u.ID == id {
			copyU := u
			return &copyU, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *stubUserRepo) Create(_ context.Context, user *domain.User) error {
	if _, exists := s.users[user.Username]; exists {
		return domain.ErrConflict
	}
	for _, u := range s.users {
		if user.Email != "" && strings.EqualFold(u.Email, user.Email) {
			return domain.ErrConflict
		}
	}
	s.users[user.Username] = *user
	return nil
}

func (s *stubUserRepo) MarkEmailVerified(_ context.Context, userID uuid.UUID, verifiedAt time.Time) error {
	for k, u := range s.users {
		if u.ID == userID {
			u.EmailVerified = true
			u.EmailVerifiedAt = &verifiedAt
			s.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

func (s *stubUserRepo) UpdatePassword(_ context.Context, userID uuid.UUID, passwordHash string) error {
	for k, u := range s.users {
		if u.ID == userID {
			u.PasswordHash = passwordHash
			s.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

func (s *stubUserRepo) CreateToken(_ context.Context, token *domain.UserToken) error {
	s.tokens[token.TokenHash] = *token
	return nil
}

func (s *stubUserRepo) FindValidToken(_ context.Context, tokenHash string, purpose domain.TokenPurpose, now time.Time) (*domain.UserToken, error) {
	tok, ok := s.tokens[tokenHash]
	if !ok || tok.Purpose != purpose || tok.UsedAt != nil || !tok.ExpiresAt.After(now) {
		return nil, domain.ErrInvalidToken
	}
	return &tok, nil
}

func (s *stubUserRepo) MarkTokenUsed(_ context.Context, tokenID uuid.UUID, usedAt time.Time) error {
	for k, tok := range s.tokens {
		if tok.ID == tokenID {
			tok.UsedAt = &usedAt
			s.tokens[k] = tok
			return nil
		}
	}
	return nil
}

func (s *stubUserRepo) CreateRefreshToken(_ context.Context, token *domain.RefreshToken) error {
	s.refreshTokens[token.TokenHash] = *token
	return nil
}

func (s *stubUserRepo) FindRefreshTokenByHash(_ context.Context, tokenHash string) (*domain.RefreshToken, error) {
	tok, ok := s.refreshTokens[tokenHash]
	if !ok {
		return nil, domain.ErrInvalidToken
	}
	return &tok, nil
}

func (s *stubUserRepo) RevokeRefreshToken(_ context.Context, tokenID uuid.UUID, revokedAt time.Time) error {
	for k, tok := range s.refreshTokens {
		if tok.ID == tokenID {
			tok.RevokedAt = &revokedAt
			s.refreshTokens[k] = tok
		}
	}
	return nil
}

func (s *stubUserRepo) RevokeAllUserRefreshTokens(_ context.Context, userID uuid.UUID, revokedAt time.Time) error {
	for k, tok := range s.refreshTokens {
		if tok.UserID == userID && tok.RevokedAt == nil {
			tok.RevokedAt = &revokedAt
			s.refreshTokens[k] = tok
		}
	}
	return nil
}

func (s *stubUserRepo) RevokeJTI(_ context.Context, jti uuid.UUID, _ uuid.UUID, _ time.Time) error {
	s.revokedJTIs[jti] = true
	return nil
}

func (s *stubUserRepo) IsJTIRevoked(_ context.Context, jti uuid.UUID) (bool, error) {
	return s.revokedJTIs[jti], nil
}

func (s *stubUserRepo) GetActiveEULA(_ context.Context) (*domain.EULADocument, error) {
	for _, d := range s.eulaDocs {
		if d.IsActive {
			c := d
			return &c, nil
		}
	}
	return nil, domain.ErrEULANotFound
}

func (s *stubUserRepo) GetEULAByVersion(_ context.Context, version string) (*domain.EULADocument, error) {
	d, ok := s.eulaDocs[version]
	if !ok {
		return nil, domain.ErrEULANotFound
	}
	return &d, nil
}

func (s *stubUserRepo) ListEULAVersions(_ context.Context) ([]domain.EULADocument, error) {
	out := make([]domain.EULADocument, 0, len(s.eulaDocs))
	for _, d := range s.eulaDocs {
		out = append(out, d)
	}
	return out, nil
}

func (s *stubUserRepo) RecordEULAAcceptance(_ context.Context, acceptance *domain.UserEULAAcceptance) error {
	s.eulaAcceptances = append(s.eulaAcceptances, *acceptance)
	return nil
}

func (s *stubUserRepo) UpdateUserEULA(_ context.Context, userID uuid.UUID, version string, acceptedAt time.Time) error {
	for k, u := range s.users {
		if u.ID == userID {
			u.EULAVersion = version
			u.EULAAcceptedAt = &acceptedAt
			s.users[k] = u
			return nil
		}
	}
	return domain.ErrNotFound
}

type stubEmailSender struct {
	lastVerifyToken string
	lastResetToken  string
}

func (s *stubEmailSender) SendVerificationEmail(_ context.Context, _, _, token string) error {
	s.lastVerifyToken = token
	return nil
}

func (s *stubEmailSender) SendPasswordResetEmail(_ context.Context, _, _, token string) error {
	s.lastResetToken = token
	return nil
}

type stubHasher struct{}

func (stubHasher) Hash(_ context.Context, password string) (string, error) {
	return "hashed:" + password, nil
}

func (stubHasher) Compare(_ context.Context, password, encodedHash string) (bool, error) {
	if encodedHash == "corrupt" {
		return false, errors.New("corrupt hash")
	}
	return password == encodedHash || "hashed:"+password == encodedHash, nil
}

func TestAuthUsecase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := newStubUserRepo()
	repo.users["frodo"] = domain.User{ID: uuid.New(), Username: "frodo", Email: "frodo@shire.me", PasswordHash: "secret"}
	repo.users["saruman"] = domain.User{ID: uuid.New(), Username: "saruman", PasswordHash: "corrupt"}

	uc := NewAuthUsecase(repo, stubHasher{}, logger)

	user, err := uc.Authenticate(context.Background(), "frodo", "secret")
	if err != nil || user.Username != "frodo" {
		t.Fatalf("expected valid login, got user=%v err=%v", user, err)
	}

	// Authenticate by email
	userByEmail, err := uc.Authenticate(context.Background(), "frodo@shire.me", "secret")
	if err != nil || userByEmail.Username != "frodo" {
		t.Fatalf("expected valid email login, got user=%v err=%v", userByEmail, err)
	}

	if _, err := uc.Authenticate(context.Background(), "frodo", "wrong"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Errorf("wrong password err = %v, want ErrUnauthorized", err)
	}

	if _, err := uc.Authenticate(context.Background(), "gandalf", "secret"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Errorf("missing user err = %v, want ErrUnauthorized", err)
	}

	if _, err := uc.Authenticate(context.Background(), "", ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Errorf("empty credentials err = %v, want ErrUnauthorized", err)
	}

	if _, err := uc.Authenticate(context.Background(), "saruman", "anything"); err == nil {
		t.Error("expected error for corrupt password hash")
	}
}

func TestAccountLifecycle(t *testing.T) {
	ctx := context.Background()
	repo := newStubUserRepo()
	mailer := &stubEmailSender{}
	uc := NewAccountUsecaseWithJWTSecret(repo, repo, mailer, stubHasher{}, nil, "test-jwt-secret-at-least-32-characters", repo)

	// 0. Register fails if EULA is not accepted or outdated
	if _, err := uc.Register(ctx, RegisterInput{
		Username:     "mochi",
		Email:        "mochi@yarn.shop",
		Password:     "supersecret",
		EULAAccepted: false,
	}); !errors.Is(err, domain.ErrEULARequired) {
		t.Fatalf("expected ErrEULARequired when EULAAccepted=false, got %v", err)
	}
	if _, err := uc.Register(ctx, RegisterInput{
		Username:     "mochi",
		Email:        "mochi@yarn.shop",
		Password:     "supersecret",
		EULAAccepted: true,
		EULAVersion:  "0.0.1",
	}); !errors.Is(err, domain.ErrEULAVersionMismatch) {
		t.Fatalf("expected ErrEULAVersionMismatch for outdated EULA, got %v", err)
	}

	// 1. Register creates unverified account with EULA recorded and sends token
	user, err := uc.Register(ctx, RegisterInput{
		Username:     "mochi",
		Email:        "mochi@yarn.shop",
		Password:     "Supersecret1!",
		EULAAccepted: true,
		EULAVersion:  domain.CurrentEULAVersion,
		IPAddress:    "127.0.0.1",
		UserAgent:    "vitest",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if user.EULAVersion != domain.CurrentEULAVersion || len(repo.eulaAcceptances) != 1 {
		t.Fatalf("expected EULA version %s and 1 acceptance audit record, got %q (%d)", domain.CurrentEULAVersion, user.EULAVersion, len(repo.eulaAcceptances))
	}
	if user.EmailVerified {
		t.Fatal("expected new user to start unverified")
	}
	if mailer.lastVerifyToken == "" {
		t.Fatal("expected verification token to be sent")
	}

	// 2. Verify email
	if err := uc.VerifyEmail(ctx, mailer.lastVerifyToken); err != nil {
		t.Fatalf("verify email failed: %v", err)
	}
	verifiedUser, err := uc.Authenticate(ctx, "mochi@yarn.shop", "Supersecret1!")
	if err != nil || !verifiedUser.EmailVerified {
		t.Fatalf("expected verified user after VerifyEmail, got verified=%v err=%v", verifiedUser.EmailVerified, err)
	}

	// Token cannot be reused
	if err := uc.VerifyEmail(ctx, mailer.lastVerifyToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken on token reuse, got %v", err)
	}

	// 3. Forgot password & reset password
	if err := uc.ForgotPassword(ctx, "mochi@yarn.shop"); err != nil {
		t.Fatalf("forgot password failed: %v", err)
	}
	pairBeforeReset, err := uc.IssueTokenPair(ctx, verifiedUser)
	if err != nil {
		t.Fatalf("IssueTokenPair before reset failed: %v", err)
	}

	if mailer.lastResetToken == "" {
		t.Fatal("expected reset token to be sent")
	}
	if err := uc.ResetPassword(ctx, mailer.lastResetToken, "Newpassword123!"); err != nil {
		t.Fatalf("reset password failed: %v", err)
	}

	// All existing refresh tokens are revoked on password reset
	if _, err := uc.RefreshSession(ctx, pairBeforeReset.RefreshToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected existing refresh token to be revoked after ResetPassword, got %v", err)
	}

	// Old password fails, new password succeeds
	if _, err := uc.Authenticate(ctx, "mochi", "Supersecret1!"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected old password to fail, got %v", err)
	}
	if _, err := uc.Authenticate(ctx, "mochi", "Newpassword123!"); err != nil {
		t.Fatalf("expected new password to succeed, got %v", err)
	}
}

func TestRefreshTokenRotationAndJTIRevocation(t *testing.T) {
	ctx := context.Background()
	repo := newStubUserRepo()
	mailer := &stubEmailSender{}
	uc := NewAccountUsecaseWithJWTSecret(repo, repo, mailer, stubHasher{}, nil, "test-jwt-secret-at-least-32-characters", repo)

	user, err := uc.Register(ctx, RegisterInput{
		Username:     "teddy",
		Email:        "teddy@yarn.shop",
		Password:     "Password123!",
		EULAAccepted: true,
		EULAVersion:  domain.CurrentEULAVersion,
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	pair1, err := uc.IssueTokenPair(ctx, user)
	if err != nil {
		t.Fatalf("IssueTokenPair failed: %v", err)
	}
	if pair1.AccessToken == "" || pair1.RefreshToken == "" || pair1.JTI == "" {
		t.Fatal("expected non-empty accessToken, refreshToken, and jti")
	}

	// Validate access token succeeds before logout
	claims, err := uc.ValidateAccessToken(ctx, pair1.AccessToken)
	if err != nil || claims.JTI != pair1.JTI {
		t.Fatalf("ValidateAccessToken failed: claims=%+v err=%v", claims, err)
	}

	// Rotate refresh token
	pair2, err := uc.RefreshSession(ctx, pair1.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshSession failed: %v", err)
	}
	if pair2.RefreshToken == pair1.RefreshToken || pair2.JTI == pair1.JTI {
		t.Fatal("expected rotated refreshToken and new jti")
	}

	// Reusing old refresh token triggers reuse detection and revokes pair2 too
	if _, err := uc.RefreshSession(ctx, pair1.RefreshToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on refresh reuse, got %v", err)
	}
	if _, err := uc.RefreshSession(ctx, pair2.RefreshToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected pair2 to be revoked after reuse detection, got %v", err)
	}

	// Logout revokes access token jti immediately
	pair3, err := uc.IssueTokenPair(ctx, user)
	if err != nil {
		t.Fatalf("IssueTokenPair failed: %v", err)
	}
	if err := uc.Logout(ctx, user.ID, pair3.JTI, time.Now().Add(time.Minute).Unix(), pair3.RefreshToken); err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	if _, err := uc.ValidateAccessToken(ctx, pair3.AccessToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after jti revocation, got %v", err)
	}
}

func TestEULAVersioningAndCompareDiff(t *testing.T) {
	ctx := context.Background()
	repo := newStubUserRepo()
	// Simulate upgrading active EULA from 1.0.1 -> 1.1.0
	vPrev := repo.eulaDocs[domain.CurrentEULAVersion]
	vPrev.IsActive = false
	repo.eulaDocs[domain.CurrentEULAVersion] = vPrev
	repo.eulaDocs["1.1.0"] = domain.EULADocument{
		Version:  "1.1.0",
		Title:    "Crochetee End-User License Agreement (EULA)",
		Content:  vPrev.Content + "\n\n8. EXPORT\nYou may export your patterns as JSON anytime.",
		IsActive: true,
	}

	uc := NewAccountUsecaseWithJWTSecret(repo, repo, &stubEmailSender{}, stubHasher{}, nil, "test-jwt-secret-at-least-32-characters", repo)
	active, err := uc.GetActiveEULA(ctx)
	if err != nil || active.Version != "1.1.0" {
		t.Fatalf("expected active EULA 1.1.0, got %+v (err=%v)", active, err)
	}

	cmp, err := uc.CompareEULA(ctx, domain.CurrentEULAVersion, "")
	if err != nil {
		t.Fatalf("CompareEULA failed: %v", err)
	}
	if cmp.FromVersion != domain.CurrentEULAVersion || cmp.ToVersion != "1.1.0" {
		t.Fatalf("unexpected versions in comparison: %+v", cmp)
	}

	var addedLines int
	for _, line := range cmp.Changes {
		if line.Type == "added" {
			addedLines++
		}
	}
	if addedLines == 0 {
		t.Fatal("expected added diff lines between 1.0.0 and 1.1.0")
	}
}

func TestChangePassword(t *testing.T) {
	ctx := context.Background()
	repo := newStubUserRepo()
	uc := NewAccountUsecaseWithJWTSecret(repo, repo, &stubEmailSender{}, stubHasher{}, nil, "test-jwt-secret-at-least-32-characters", repo)

	user, err := uc.Register(ctx, RegisterInput{
		Username:     "stitcher",
		Email:        "stitcher@yarn.shop",
		Password:     "InitialPass1!",
		EULAAccepted: true,
		EULAVersion:  domain.CurrentEULAVersion,
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	if err := uc.ChangePassword(ctx, user.ID, "wrongPass", "UpdatedPass2!"); err == nil {
		t.Fatal("expected error for incorrect current password")
	}
	if err := uc.ChangePassword(ctx, user.ID, "InitialPass1!", "short"); err == nil {
		t.Fatal("expected error for short new password")
	}
	if err := uc.ChangePassword(ctx, user.ID, "InitialPass1!", "InitialPass1!"); err == nil {
		t.Fatal("expected error when new password matches current password")
	}

	pairBeforeChange, err := uc.IssueTokenPair(ctx, user)
	if err != nil {
		t.Fatalf("IssueTokenPair before password change failed: %v", err)
	}

	if err := uc.ChangePassword(ctx, user.ID, "InitialPass1!", "UpdatedPass2!"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	if _, err := uc.RefreshSession(ctx, pairBeforeChange.RefreshToken); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected existing refresh token to be revoked after ChangePassword, got %v", err)
	}

	if _, err := uc.Authenticate(ctx, "stitcher", "InitialPass1!"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected old password to fail after change, got %v", err)
	}
	if _, err := uc.Authenticate(ctx, "stitcher", "UpdatedPass2!"); err != nil {
		t.Fatalf("expected new password to succeed after change, got %v", err)
	}
}

func TestPasswordPolicyValidation(t *testing.T) {
	tooLong73Bytes := strings.Repeat("a", 70) + "1!a" // 73 bytes
	cases := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{"too short", "Aa1!", true},
		{"missing number", "Abcdefg!", true},
		{"missing symbol", "Abcdefg1", true},
		{"missing letter", "12345678!", true},
		{"over 72 bytes", tooLong73Bytes, true},
		{"exact 72 bytes valid", strings.Repeat("a", 70) + "1!", false},
		{"standard valid", "YarnCraft99!", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.password)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %q, got %v", tc.name, err)
			}
		})
	}
}

func TestPerAccountLoginLockout(t *testing.T) {
	ctx := context.Background()
	repo := newStubUserRepo()
	uc := NewAccountUsecaseWithJWTSecret(repo, repo, &stubEmailSender{}, stubHasher{}, nil, "test-jwt-secret-at-least-32-characters", repo)

	if _, err := uc.Register(ctx, RegisterInput{
		Username:     "koala",
		Email:        "koala@yarn.shop",
		Password:     "KoalaYarn9!",
		EULAAccepted: true,
		EULAVersion:  domain.CurrentEULAVersion,
	}); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// First 4 bad attempts return ErrUnauthorized
	for i := range 4 {
		if _, err := uc.Authenticate(ctx, "koala", "WrongPass1!"); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("attempt %d expected ErrUnauthorized, got %v", i+1, err)
		}
	}

	// 5th bad attempt locks account and subsequent attempts (even via email or right password) return ErrTooManyAttempts
	if _, err := uc.Authenticate(ctx, "koala", "WrongPass1!"); !errors.Is(err, domain.ErrTooManyAttempts) {
		t.Fatalf("5th attempt expected ErrTooManyAttempts, got %v", err)
	}
	if _, err := uc.Authenticate(ctx, "koala@yarn.shop", "KoalaYarn9!"); !errors.Is(err, domain.ErrTooManyAttempts) {
		t.Fatalf("email attempt during lockout expected ErrTooManyAttempts, got %v", err)
	}

	// Unknown identifiers also lock consistently without user enumeration
	for i := range 4 {
		if _, err := uc.Authenticate(ctx, "ghost@yarn.shop", "WrongPass1!"); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("unknown attempt %d expected ErrUnauthorized, got %v", i+1, err)
		}
	}
	if _, err := uc.Authenticate(ctx, "ghost@yarn.shop", "WrongPass1!"); !errors.Is(err, domain.ErrTooManyAttempts) {
		t.Fatalf("unknown 5th attempt expected ErrTooManyAttempts, got %v", err)
	}
}
