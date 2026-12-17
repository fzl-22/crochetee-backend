package database

import (
	"strings"
	"testing"
)

func TestApplySSLMode(t *testing.T) {
	tests := []struct {
		name       string
		dsn        string
		sslEnabled bool
		wantSub    string
	}{
		{
			name:       "uri default ssl disabled",
			dsn:        "postgres://crochetee:crochetee@localhost:5432/crochetee",
			sslEnabled: false,
			wantSub:    "sslmode=disable",
		},
		{
			name:       "uri overrides require when ssl disabled",
			dsn:        "postgres://crochetee:crochetee@localhost:5432/crochetee?sslmode=require",
			sslEnabled: false,
			wantSub:    "sslmode=disable",
		},
		{
			name:       "uri upgrades disable to require when ssl enabled",
			dsn:        "postgres://crochetee:crochetee@localhost:5432/crochetee?sslmode=disable",
			sslEnabled: true,
			wantSub:    "sslmode=require",
		},
		{
			name:       "uri preserves verify-full when ssl enabled",
			dsn:        "postgres://crochetee:crochetee@localhost:5432/crochetee?sslmode=verify-full",
			sslEnabled: true,
			wantSub:    "sslmode=verify-full",
		},
		{
			name:       "keyval sets disable when ssl disabled",
			dsn:        "host=localhost port=5432 user=crochetee dbname=crochetee",
			sslEnabled: false,
			wantSub:    "sslmode=disable",
		},
		{
			name:       "keyval sets require when ssl enabled",
			dsn:        "host=localhost port=5432 user=crochetee dbname=crochetee sslmode=disable",
			sslEnabled: true,
			wantSub:    "sslmode=require",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ApplySSLMode(tc.dsn, tc.sslEnabled)
			if !strings.Contains(got, tc.wantSub) {
				t.Errorf("ApplySSLMode(%q, %v) = %q, want substring %q", tc.dsn, tc.sslEnabled, got, tc.wantSub)
			}
		})
	}
}

func TestParseDSNTargetAndSQLOperation(t *testing.T) {
	tests := []struct {
		name     string
		dsn      string
		wantHost string
		wantPort string
		wantDB   string
	}{
		{
			name:     "url dsn with port",
			dsn:      "postgres://crochetee:crochetee@db.internal:5433/crochetee_prod?sslmode=require",
			wantHost: "db.internal",
			wantPort: "5433",
			wantDB:   "crochetee_prod",
		},
		{
			name:     "url dsn default port",
			dsn:      "postgres://crochetee:crochetee@localhost/crochetee",
			wantHost: "localhost",
			wantPort: "5432",
			wantDB:   "crochetee",
		},
		{
			name:     "keyval dsn",
			dsn:      "host=pg.local port=5434 user=crochetee dbname=appdb sslmode=disable",
			wantHost: "pg.local",
			wantPort: "5434",
			wantDB:   "appdb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port, dbName := parseDSNTarget(tc.dsn)
			if host != tc.wantHost || port != tc.wantPort || dbName != tc.wantDB {
				t.Errorf("parseDSNTarget(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tc.dsn, host, port, dbName, tc.wantHost, tc.wantPort, tc.wantDB)
			}
		})
	}

	if op := sqlOperation("  select COUNT(*) FROM redirect_events"); op != "SELECT" {
		t.Errorf("sqlOperation(select) = %q, want SELECT", op)
	}
	if op := sqlOperation(""); op != "SELECT" {
		t.Errorf("sqlOperation(empty) = %q, want SELECT", op)
	}
}
