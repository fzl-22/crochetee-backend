package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrInvalidJWT       = errors.New("invalid or expired jwt")
	ErrJWTNotConfigured = errors.New("jwt secret is not configured")
)

type AccessClaims struct {
	Sub           string `json:"sub"`
	Username      string `json:"username"`
	EmailVerified bool   `json:"email_verified"`
	JTI           string `json:"jti"`
	IssuedAt      int64  `json:"iat"`
	ExpiresAt     int64  `json:"exp"`
}

type JWTManager struct {
	secret []byte
	ttl    time.Duration
}

func NewJWTManager(secret string, ttl time.Duration) *JWTManager {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &JWTManager{
		secret: []byte(strings.TrimSpace(secret)),
		ttl:    ttl,
	}
}

func (m *JWTManager) TTL() time.Duration {
	return m.ttl
}

func (m *JWTManager) IssueAccessToken(userID uuid.UUID, username string, emailVerified bool, now time.Time) (token string, jti string, expiresAt time.Time, err error) {
	if len(m.secret) == 0 {
		return "", "", time.Time{}, ErrJWTNotConfigured
	}
	jti = uuid.NewString()
	expiresAt = now.UTC().Add(m.ttl)

	headerBytes, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	if err != nil {
		return "", "", time.Time{}, err
	}

	claims := AccessClaims{
		Sub:           userID.String(),
		Username:      username,
		EmailVerified: emailVerified,
		JTI:           jti,
		IssuedAt:      now.UTC().Unix(),
		ExpiresAt:     expiresAt.Unix(),
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", "", time.Time{}, err
	}

	headerEnc := base64.RawURLEncoding.EncodeToString(headerBytes)
	claimsEnc := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := headerEnc + "." + claimsEnc

	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(signingInput))
	sigEnc := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sigEnc, jti, expiresAt, nil
}

func (m *JWTManager) ParseAccessToken(token string, now time.Time) (*AccessClaims, error) {
	if len(m.secret) == 0 {
		return nil, ErrJWTNotConfigured
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidJWT
	}

	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	actualSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(expectedSig, actualSig) {
		return nil, ErrInvalidJWT
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidJWT
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, ErrInvalidJWT
	}
	if header.Alg != "HS256" || header.Typ != "JWT" {
		return nil, ErrInvalidJWT
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidJWT
	}

	var claims AccessClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, ErrInvalidJWT
	}
	if claims.Sub == "" || claims.JTI == "" || now.UTC().Unix() >= claims.ExpiresAt {
		return nil, ErrInvalidJWT
	}
	return &claims, nil
}
