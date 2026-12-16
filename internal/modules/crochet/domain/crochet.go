package domain

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound     = errors.New("crochet project not found")
	ErrUnauthorized = errors.New("unauthorized")
	ErrInvalidInput = errors.New("invalid crochet project")
)

type RoundInstruction struct {
	ID                string `json:"id"`
	RoundNumber       int    `json:"roundNumber"`
	Instruction       string `json:"instruction"`
	StitchCount       int    `json:"stitchCount"`
	RepeatCount       int    `json:"repeatCount"`
	ColorHex          string `json:"colorHex,omitempty"`
	SecondaryColorHex string `json:"secondaryColorHex,omitempty"`
	Motif             string `json:"motif,omitempty"`
	Completed         bool   `json:"completed,omitempty"`
	Note              string `json:"note,omitempty"`
}

type PartLayout struct {
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Rotation float64 `json:"rotation"`
	ZIndex   int     `json:"zIndex"`
}

type CrochetPart struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Role        string             `json:"role"`
	ColorHex    string             `json:"colorHex"`
	Rounds      []RoundInstruction `json:"rounds"`
	Layout      PartLayout         `json:"layout"`
	HasFace     bool               `json:"hasFace,omitempty"`
	FaceOffsetY *float64           `json:"faceOffsetY,omitempty"`
}

type GaugeOverride struct {
	StitchesPer10Cm *float64 `json:"stitchesPer10Cm,omitempty"`
	RowsPer10Cm     *float64 `json:"rowsPer10Cm,omitempty"`
}

type CrochetProject struct {
	ID            string         `json:"id"`
	UserID        uuid.UUID      `json:"userId,omitempty"`
	Name          string         `json:"name"`
	Category      string         `json:"category"`
	HookID        string         `json:"hookId"`
	YarnWeightID  string         `json:"yarnWeightId"`
	GaugeOverride *GaugeOverride `json:"gaugeOverride,omitempty"`
	Parts         []CrochetPart  `json:"parts"`
	Notes         string         `json:"notes"`
	CreatedAt     time.Time      `json:"createdAt"`
	UpdatedAt     time.Time      `json:"updatedAt"`
}

// Validate checks core domain invariants before persistence.
func (p *CrochetProject) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("project name is required")
	}
	if strings.TrimSpace(p.HookID) == "" {
		return errors.New("hookId is required")
	}
	if strings.TrimSpace(p.YarnWeightID) == "" {
		return errors.New("yarnWeightId is required")
	}
	for _, part := range p.Parts {
		if strings.TrimSpace(part.Name) == "" {
			return errors.New("part name is required")
		}
		for _, r := range part.Rounds {
			if r.StitchCount < 1 || r.RepeatCount < 1 {
				return errors.New("round stitchCount and repeatCount must be at least 1")
			}
		}
	}
	return nil
}

// TotalStitches computes total stitches across all parts and rounds.
func (p *CrochetProject) TotalStitches() int {
	total := 0
	for _, part := range p.Parts {
		for _, r := range part.Rounds {
			rep := r.RepeatCount
			if rep < 1 {
				rep = 1
			}
			total += r.StitchCount * rep
		}
	}
	return total
}

// TotalRounds computes total effective rounds across all parts.
func (p *CrochetProject) TotalRounds() int {
	total := 0
	for _, part := range p.Parts {
		for _, r := range part.Rounds {
			rep := r.RepeatCount
			if rep < 1 {
				rep = 1
			}
			total += rep
		}
	}
	return total
}

type CrochetProjectRepository interface {
	ListByUser(ctx context.Context, userID uuid.UUID) ([]CrochetProject, error)
	FindByID(ctx context.Context, id string, userID uuid.UUID) (*CrochetProject, error)
	Save(ctx context.Context, project *CrochetProject) error
	Delete(ctx context.Context, id string, userID uuid.UUID) error
}
