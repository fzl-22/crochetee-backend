package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"crochetee/backend/internal/modules/crochet/domain"
)

type crochetProjectModel struct {
	ID            string          `gorm:"column:id;type:uuid;primaryKey"`
	UserID        uuid.UUID       `gorm:"column:user_id;type:uuid;not null"`
	Name          string          `gorm:"column:name;not null"`
	Category      string          `gorm:"column:category;not null"`
	HookID        string          `gorm:"column:hook_id;not null"`
	YarnWeightID  string          `gorm:"column:yarn_weight_id;not null"`
	GaugeOverride json.RawMessage `gorm:"column:gauge_override;type:jsonb"`
	Parts         json.RawMessage `gorm:"column:parts;type:jsonb;not null"`
	Notes         string          `gorm:"column:notes;not null"`
	CreatedAt     time.Time       `gorm:"column:created_at"`
	UpdatedAt     time.Time       `gorm:"column:updated_at"`
}

func (crochetProjectModel) TableName() string {
	return "crochet_projects"
}

type PostgresCrochetRepository struct {
	db *gorm.DB
}

func NewPostgresCrochetRepository(db *gorm.DB) *PostgresCrochetRepository {
	return &PostgresCrochetRepository{db: db}
}

func (r *PostgresCrochetRepository) ListByUser(ctx context.Context, userID uuid.UUID) ([]domain.CrochetProject, error) {
	var models []crochetProjectModel
	if err := r.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("updated_at DESC").
		Find(&models).Error; err != nil {
		return nil, err
	}

	projects := make([]domain.CrochetProject, 0, len(models))
	for _, m := range models {
		p, err := toDomain(m)
		if err != nil {
			return nil, err
		}
		projects = append(projects, *p)
	}
	return projects, nil
}

func (r *PostgresCrochetRepository) FindByID(ctx context.Context, id string, userID uuid.UUID) (*domain.CrochetProject, error) {
	var m crochetProjectModel
	err := r.db.WithContext(ctx).
		Where("id = ? AND user_id = ?", id, userID).
		First(&m).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return toDomain(m)
}

func (r *PostgresCrochetRepository) Save(ctx context.Context, project *domain.CrochetProject) error {
	m, err := fromDomain(project)
	if err != nil {
		return err
	}
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"name", "category", "hook_id", "yarn_weight_id", "gauge_override", "parts", "notes", "updated_at"}),
		}).
		Create(&m).Error
}

func (r *PostgresCrochetRepository) Delete(ctx context.Context, id string, userID uuid.UUID) error {
	res := r.db.WithContext(ctx).
		Where("id = ? AND user_id = ?", id, userID).
		Delete(&crochetProjectModel{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func fromDomain(p *domain.CrochetProject) (crochetProjectModel, error) {
	partsBytes, err := json.Marshal(p.Parts)
	if err != nil {
		return crochetProjectModel{}, err
	}
	var gaugeBytes json.RawMessage
	if p.GaugeOverride != nil {
		gaugeBytes, err = json.Marshal(p.GaugeOverride)
		if err != nil {
			return crochetProjectModel{}, err
		}
	}
	return crochetProjectModel{
		ID:            p.ID,
		UserID:        p.UserID,
		Name:          p.Name,
		Category:      p.Category,
		HookID:        p.HookID,
		YarnWeightID:  p.YarnWeightID,
		GaugeOverride: gaugeBytes,
		Parts:         partsBytes,
		Notes:         p.Notes,
		CreatedAt:     p.CreatedAt,
		UpdatedAt:     p.UpdatedAt,
	}, nil
}

func toDomain(m crochetProjectModel) (*domain.CrochetProject, error) {
	var parts []domain.CrochetPart
	if len(m.Parts) > 0 {
		if err := json.Unmarshal(m.Parts, &parts); err != nil {
			return nil, err
		}
	}
	if parts == nil {
		parts = []domain.CrochetPart{}
	}

	var gauge *domain.GaugeOverride
	if len(m.GaugeOverride) > 0 && string(m.GaugeOverride) != "null" {
		var g domain.GaugeOverride
		if err := json.Unmarshal(m.GaugeOverride, &g); err != nil {
			return nil, err
		}
		gauge = &g
	}

	return &domain.CrochetProject{
		ID:            m.ID,
		UserID:        m.UserID,
		Name:          m.Name,
		Category:      m.Category,
		HookID:        m.HookID,
		YarnWeightID:  m.YarnWeightID,
		GaugeOverride: gauge,
		Parts:         parts,
		Notes:         m.Notes,
		CreatedAt:     m.CreatedAt,
		UpdatedAt:     m.UpdatedAt,
	}, nil
}
