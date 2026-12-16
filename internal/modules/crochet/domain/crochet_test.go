package domain

import "testing"

func TestCrochetProjectValidate(t *testing.T) {
	valid := CrochetProject{
		Name:         "Pine Sweater Bunny",
		HookID:       "hook-4.0",
		YarnWeightID: "worsted",
		Parts: []CrochetPart{
			{
				ID:       "p1",
				Name:     "Head",
				Role:     "head",
				ColorHex: "#D8B994",
				Rounds: []RoundInstruction{
					{ID: "r1", RoundNumber: 1, Instruction: "MR, 6 sc", StitchCount: 6, RepeatCount: 1},
					{ID: "r2", RoundNumber: 2, Instruction: "6 inc", StitchCount: 12, RepeatCount: 2},
				},
			},
		},
	}

	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid project, got error: %v", err)
	}
	if got := valid.TotalStitches(); got != 30 {
		t.Fatalf("expected 30 total stitches, got %d", got)
	}
	if got := valid.TotalRounds(); got != 3 {
		t.Fatalf("expected 3 total rounds, got %d", got)
	}

	cases := []struct {
		name    string
		mutate  func(p *CrochetProject)
	}{
		{
			name:   "empty name",
			mutate: func(p *CrochetProject) { p.Name = "   " },
		},
		{
			name:   "empty hookId",
			mutate: func(p *CrochetProject) { p.HookID = "" },
		},
		{
			name:   "empty yarnWeightId",
			mutate: func(p *CrochetProject) { p.YarnWeightID = "" },
		},
		{
			name:   "empty part name",
			mutate: func(p *CrochetProject) { p.Parts[0].Name = "" },
		},
		{
			name:   "zero stitch count",
			mutate: func(p *CrochetProject) { p.Parts[0].Rounds[0].StitchCount = 0 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			copyProj := valid
			copyProj.Parts = append([]CrochetPart(nil), valid.Parts...)
			copyProj.Parts[0].Rounds = append([]RoundInstruction(nil), valid.Parts[0].Rounds...)
			tc.mutate(&copyProj)
			if err := copyProj.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
