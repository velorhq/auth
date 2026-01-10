package service

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type TokenService struct {
	accessSecret  string
	refreshSecret string
	verifySecret  string
}

type TokenClaims struct {
	UserID             uuid.UUID  `json:"user_id"`
	Email              string     `json:"email,omitempty"`
	Phone              string     `json:"phone,omitempty"`
	SessionID          *uuid.UUID `json:"session_id,omitempty"`
	DeviceID           *uuid.UUID `json:"device_id,omitempty"`
	TokenType          string     `json:"token_type"`                    // "access", "refresh", "verification"
	Purpose            string     `json:"purpose,omitempty"`             // For verification tokens
	VerificationMethod string     `json:"verification_method,omitempty"` // "OTP" or "PASSCODE"
	jwt.RegisteredClaims
}

func NewTokenService(accessSecret, refreshSecret, verifySecret string) *TokenService {
	return &TokenService{
		accessSecret:  accessSecret,
		refreshSecret: refreshSecret,
		verifySecret:  verifySecret,
	}
}

// GenerateAccessToken generates a JWT access token (15 minutes)
func (s *TokenService) GenerateAccessToken(
	userID,
	sessionID,
	deviceID uuid.UUID,
	email,
	phone string,
) (string, time.Time, error) {
	expiresAt := time.Now().Add(15 * time.Minute)

	claims := &TokenClaims{
		UserID:    userID,
		Email:     email,
		Phone:     phone,
		SessionID: &sessionID,
		DeviceID:  &deviceID,
		TokenType: "access",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   userID.String(),
		},
	}

	// Update to RSA 256 later
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(s.accessSecret))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to sign access token: %w", err)
	}

	return tokenString, expiresAt, nil
}

// GenerateRefreshToken generates a JWT refresh token (7 days)
func (s *TokenService) GenerateRefreshToken(userID, sessionID uuid.UUID) (string, time.Time, error) {
	expiresAt := time.Now().Add(7 * 24 * time.Hour)

	claims := TokenClaims{
		UserID:    userID,
		SessionID: &sessionID,
		TokenType: "refresh",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   userID.String(),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(s.refreshSecret))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to sign refresh token: %w", err)
	}

	return tokenString, expiresAt, nil
}

// GenerateVerificationToken generates a short-lived token for OTP/Passcode verification
func (s *TokenService) GenerateVerificationToken(userID, deviceID uuid.UUID, purpose, verificationMethod string) (string, error) {
	expiresAt := time.Now().Add(5 * time.Minute)

	claims := TokenClaims{
		UserID:             userID,
		DeviceID:           &deviceID,
		TokenType:          "verification",
		Purpose:            purpose,
		VerificationMethod: verificationMethod,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   userID.String(),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(s.verifySecret))
	if err != nil {
		return "", fmt.Errorf("failed to sign verification token: %w", err)
	}

	return tokenString, nil
}

// ValidateAccessToken validates and parses an access token
func (s *TokenService) ValidateAccessToken(tokenString string) (*TokenClaims, error) {
	return s.validateToken(tokenString, s.accessSecret, "access")
}

// ValidateRefreshToken validates and parses a refresh token
func (s *TokenService) ValidateRefreshToken(tokenString string) (*TokenClaims, error) {
	return s.validateToken(tokenString, s.refreshSecret, "refresh")
}

// ValidateVerificationToken validates and parses a verification token
func (s *TokenService) ValidateVerificationToken(tokenString string) (*TokenClaims, error) {
	return s.validateToken(tokenString, s.verifySecret, "verification")
}

func (s *TokenService) validateToken(tokenString, secret, expectedType string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	if claims.TokenType != expectedType {
		return nil, fmt.Errorf("invalid token type: expected %s, got %s", expectedType, claims.TokenType)
	}

	return claims, nil
}

// GenerateSharedSecret generates a cryptographically secure shared secret
func (s *TokenService) GenerateSharedSecret() (string, time.Time, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", time.Time{}, fmt.Errorf("failed to generate shared secret: %w", err)
	}

	expiresAt := time.Now().Add(7 * 24 * time.Hour) // Same as refresh token
	secret := base64.URLEncoding.EncodeToString(bytes)

	return secret, expiresAt, nil
}
