package repository

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"

	"crochetee/backend/internal/modules/user/domain"
	"crochetee/backend/internal/pkg/audit"
	"crochetee/backend/internal/pkg/errattr"
)

type UserModel struct {
	ID              uuid.UUID  `gorm:"type:uuid;default:uuidv7();primaryKey;column:id"`
	Username        string     `gorm:"column:username;uniqueIndex;not null"`
	Email           *string    `gorm:"column:email;uniqueIndex"`
	PasswordHash    string     `gorm:"column:password_hash;not null"`
	EmailVerified   bool       `gorm:"column:email_verified;not null;default:false"`
	EmailVerifiedAt *time.Time `gorm:"column:email_verified_at"`
	EULAVersion     *string    `gorm:"column:eula_version"`
	EULAAcceptedAt  *time.Time `gorm:"column:eula_accepted_at"`
	audit.Columns
}

func (UserModel) TableName() string {
	return "users"
}

type UserEULAAcceptanceModel struct {
	ID          uuid.UUID `gorm:"type:uuid;default:uuidv7();primaryKey;column:id"`
	UserID      uuid.UUID `gorm:"type:uuid;column:user_id;not null"`
	EULAVersion string    `gorm:"column:eula_version;not null"`
	AcceptedAt  time.Time `gorm:"column:accepted_at;not null"`
	IPAddress   string    `gorm:"column:ip_address;not null"`
	UserAgent   string    `gorm:"column:user_agent;not null"`
}

func (UserEULAAcceptanceModel) TableName() string {
	return "user_eula_acceptances"
}

type EULADocumentModel struct {
	Version       string    `gorm:"column:version;primaryKey"`
	Title         string    `gorm:"column:title;not null"`
	EffectiveDate string    `gorm:"column:effective_date;not null"`
	Content       string    `gorm:"column:content;not null"`
	ContentSHA256 string    `gorm:"column:content_sha256;not null"`
	IsActive      bool      `gorm:"column:is_active;not null;default:false"`
	CreatedAt     time.Time `gorm:"column:created_at;not null"`
}

func (EULADocumentModel) TableName() string {
	return "eula_documents"
}

type UserTokenModel struct {
	ID        uuid.UUID  `gorm:"type:uuid;default:uuidv7();primaryKey;column:id"`
	UserID    uuid.UUID  `gorm:"type:uuid;column:user_id;not null"`
	TokenHash string     `gorm:"column:token_hash;uniqueIndex;not null"`
	Purpose   string     `gorm:"column:purpose;not null"`
	ExpiresAt time.Time  `gorm:"column:expires_at;not null"`
	UsedAt    *time.Time `gorm:"column:used_at"`
	CreatedAt time.Time  `gorm:"column:created_at;not null"`
}

func (UserTokenModel) TableName() string {
	return "user_tokens"
}

type RefreshTokenModel struct {
	ID        uuid.UUID  `gorm:"type:uuid;default:uuidv7();primaryKey;column:id"`
	UserID    uuid.UUID  `gorm:"type:uuid;column:user_id;not null"`
	TokenHash string     `gorm:"column:token_hash;uniqueIndex;not null"`
	AccessJTI uuid.UUID  `gorm:"type:uuid;column:access_jti;not null"`
	ExpiresAt time.Time  `gorm:"column:expires_at;not null"`
	RevokedAt *time.Time `gorm:"column:revoked_at"`
	CreatedAt time.Time  `gorm:"column:created_at;not null"`
}

func (RefreshTokenModel) TableName() string {
	return "refresh_tokens"
}

type RevokedJTIModel struct {
	JTI       uuid.UUID `gorm:"type:uuid;primaryKey;column:jti"`
	UserID    uuid.UUID `gorm:"type:uuid;column:user_id;not null"`
	ExpiresAt time.Time `gorm:"column:expires_at;not null"`
	RevokedAt time.Time `gorm:"column:revoked_at;not null"`
}

func (RevokedJTIModel) TableName() string {
	return "revoked_jtis"
}

type PostgresUserRepository struct {
	db *gorm.DB
}

func NewPostgresUserRepository(db *gorm.DB) *PostgresUserRepository {
	return &PostgresUserRepository{
		db: db,
	}
}

func (r *PostgresUserRepository) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	var model UserModel
	err := r.db.WithContext(ctx).Where("username = ?", username).First(&model).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrNotFound
		}
		return nil, errattr.WithAttrs(fmt.Errorf("query user: %w", err), slog.String("user", username))
	}
	return toDomainUser(model), nil
}

func (r *PostgresUserRepository) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	var model UserModel
	err := r.db.WithContext(ctx).Where("LOWER(email) = LOWER(?)", email).First(&model).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("query user by email: %w", err)
	}
	return toDomainUser(model), nil
}

func (r *PostgresUserRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	var model UserModel
	err := r.db.WithContext(ctx).Where("id = ?", id).First(&model).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("query user by id: %w", err)
	}
	return toDomainUser(model), nil
}

func (r *PostgresUserRepository) Create(ctx context.Context, user *domain.User) error {
	var emailPtr *string
	if strings.TrimSpace(user.Email) != "" {
		e := strings.ToLower(strings.TrimSpace(user.Email))
		emailPtr = &e
	}
	var eulaPtr *string
	if strings.TrimSpace(user.EULAVersion) != "" {
		v := strings.TrimSpace(user.EULAVersion)
		eulaPtr = &v
	}
	model := UserModel{
		ID:              user.ID,
		Username:        user.Username,
		Email:           emailPtr,
		PasswordHash:    user.PasswordHash,
		EmailVerified:   user.EmailVerified,
		EmailVerifiedAt: user.EmailVerifiedAt,
		EULAVersion:     eulaPtr,
		EULAAcceptedAt:  user.EULAAcceptedAt,
	}
	if model.ID == uuid.Nil {
		model.ID = uuid.New()
		user.ID = model.ID
	}

	err := r.db.WithContext(ctx).Create(&model).Error
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrConflict
		}
		return fmt.Errorf("create user: %w", err)
	}
	return nil
}

func (r *PostgresUserRepository) MarkEmailVerified(ctx context.Context, userID uuid.UUID, verifiedAt time.Time) error {
	res := r.db.WithContext(ctx).
		Model(&UserModel{}).
		Where("id = ?", userID).
		Updates(map[string]any{
			"email_verified":    true,
			"email_verified_at": verifiedAt,
			"updated_at":        verifiedAt,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *PostgresUserRepository) UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	res := r.db.WithContext(ctx).
		Model(&UserModel{}).
		Where("id = ?", userID).
		Updates(map[string]any{
			"password_hash": passwordHash,
			"updated_at":    time.Now().UTC(),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *PostgresUserRepository) CreateToken(ctx context.Context, token *domain.UserToken) error {
	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	model := UserTokenModel{
		ID:        token.ID,
		UserID:    token.UserID,
		TokenHash: token.TokenHash,
		Purpose:   string(token.Purpose),
		ExpiresAt: token.ExpiresAt,
		UsedAt:    token.UsedAt,
		CreatedAt: token.CreatedAt,
	}
	return r.db.WithContext(ctx).Create(&model).Error
}

func (r *PostgresUserRepository) FindValidToken(ctx context.Context, tokenHash string, purpose domain.TokenPurpose, now time.Time) (*domain.UserToken, error) {
	var model UserTokenModel
	err := r.db.WithContext(ctx).
		Where("token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?", tokenHash, string(purpose), now).
		First(&model).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrInvalidToken
		}
		return nil, err
	}
	return &domain.UserToken{
		ID:        model.ID,
		UserID:    model.UserID,
		TokenHash: model.TokenHash,
		Purpose:   domain.TokenPurpose(model.Purpose),
		ExpiresAt: model.ExpiresAt,
		UsedAt:    model.UsedAt,
		CreatedAt: model.CreatedAt,
	}, nil
}

func (r *PostgresUserRepository) MarkTokenUsed(ctx context.Context, tokenID uuid.UUID, usedAt time.Time) error {
	return r.db.WithContext(ctx).
		Model(&UserTokenModel{}).
		Where("id = ?", tokenID).
		Update("used_at", usedAt).Error
}

func (r *PostgresUserRepository) CreateRefreshToken(ctx context.Context, token *domain.RefreshToken) error {
	if token.ID == uuid.Nil {
		token.ID = uuid.New()
	}
	model := RefreshTokenModel{
		ID:        token.ID,
		UserID:    token.UserID,
		TokenHash: token.TokenHash,
		AccessJTI: token.AccessJTI,
		ExpiresAt: token.ExpiresAt,
		RevokedAt: token.RevokedAt,
		CreatedAt: token.CreatedAt,
	}
	return r.db.WithContext(ctx).Create(&model).Error
}

func (r *PostgresUserRepository) FindRefreshTokenByHash(ctx context.Context, tokenHash string) (*domain.RefreshToken, error) {
	var model RefreshTokenModel
	err := r.db.WithContext(ctx).Where("token_hash = ?", tokenHash).First(&model).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrInvalidToken
		}
		return nil, err
	}
	return &domain.RefreshToken{
		ID:        model.ID,
		UserID:    model.UserID,
		TokenHash: model.TokenHash,
		AccessJTI: model.AccessJTI,
		ExpiresAt: model.ExpiresAt,
		RevokedAt: model.RevokedAt,
		CreatedAt: model.CreatedAt,
	}, nil
}

func (r *PostgresUserRepository) RevokeRefreshToken(ctx context.Context, tokenID uuid.UUID, revokedAt time.Time) error {
	return r.db.WithContext(ctx).
		Model(&RefreshTokenModel{}).
		Where("id = ?", tokenID).
		Update("revoked_at", revokedAt).Error
}

func (r *PostgresUserRepository) RevokeAllUserRefreshTokens(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error {
	return r.db.WithContext(ctx).
		Model(&RefreshTokenModel{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", revokedAt).Error
}

func (r *PostgresUserRepository) RevokeJTI(ctx context.Context, jti uuid.UUID, userID uuid.UUID, expiresAt time.Time) error {
	model := RevokedJTIModel{
		JTI:       jti,
		UserID:    userID,
		ExpiresAt: expiresAt,
		RevokedAt: time.Now().UTC(),
	}
	return r.db.WithContext(ctx).Save(&model).Error
}

func (r *PostgresUserRepository) IsJTIRevoked(ctx context.Context, jti uuid.UUID) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).
		Model(&RevokedJTIModel{}).
		Where("jti = ?", jti).
		Count(&count).Error
	return count > 0, err
}

func (r *PostgresUserRepository) GetActiveEULA(ctx context.Context) (*domain.EULADocument, error) {
	var m EULADocumentModel
	err := r.db.WithContext(ctx).
		Where("is_active = ?", true).
		Order("created_at DESC").
		First(&m).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrEULANotFound
		}
		return nil, err
	}
	return toDomainEULA(m), nil
}

func (r *PostgresUserRepository) GetEULAByVersion(ctx context.Context, version string) (*domain.EULADocument, error) {
	var m EULADocumentModel
	err := r.db.WithContext(ctx).
		Where("version = ?", version).
		First(&m).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrEULANotFound
		}
		return nil, err
	}
	return toDomainEULA(m), nil
}

func (r *PostgresUserRepository) ListEULAVersions(ctx context.Context) ([]domain.EULADocument, error) {
	var models []EULADocumentModel
	if err := r.db.WithContext(ctx).
		Order("created_at DESC").
		Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domain.EULADocument, 0, len(models))
	for _, m := range models {
		out = append(out, *toDomainEULA(m))
	}
	return out, nil
}

func toDomainEULA(m EULADocumentModel) *domain.EULADocument {
	return &domain.EULADocument{
		Version:       m.Version,
		Title:         m.Title,
		EffectiveDate: m.EffectiveDate,
		Content:       m.Content,
		ContentSHA256: m.ContentSHA256,
		IsActive:      m.IsActive,
		CreatedAt:     m.CreatedAt,
	}
}

func (r *PostgresUserRepository) RecordEULAAcceptance(ctx context.Context, acceptance *domain.UserEULAAcceptance) error {
	if acceptance.ID == uuid.Nil {
		acceptance.ID = uuid.New()
	}
	model := UserEULAAcceptanceModel{
		ID:          acceptance.ID,
		UserID:      acceptance.UserID,
		EULAVersion: acceptance.EULAVersion,
		AcceptedAt:  acceptance.AcceptedAt,
		IPAddress:   acceptance.IPAddress,
		UserAgent:   acceptance.UserAgent,
	}
	return r.db.WithContext(ctx).Create(&model).Error
}

func (r *PostgresUserRepository) UpdateUserEULA(ctx context.Context, userID uuid.UUID, version string, acceptedAt time.Time) error {
	res := r.db.WithContext(ctx).
		Model(&UserModel{}).
		Where("id = ?", userID).
		Updates(map[string]any{
			"eula_version":     version,
			"eula_accepted_at": acceptedAt,
			"updated_at":       acceptedAt,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func toDomainUser(model UserModel) *domain.User {
	email := ""
	if model.Email != nil {
		email = *model.Email
	}
	eulaVersion := ""
	if model.EULAVersion != nil {
		eulaVersion = *model.EULAVersion
	}
	return &domain.User{
		ID:              model.ID,
		Username:        model.Username,
		Email:           email,
		PasswordHash:    model.PasswordHash,
		EmailVerified:   model.EmailVerified,
		EmailVerifiedAt: model.EmailVerifiedAt,
		EULAVersion:     eulaVersion,
		EULAAcceptedAt:  model.EULAAcceptedAt,
		Fields:          audit.ToFields(model.Columns),
	}
}
