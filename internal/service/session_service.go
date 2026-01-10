package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/domain"
	"github.com/velorhq/auth/internal/dto"
	"github.com/velorhq/auth/internal/errors"
	"github.com/velorhq/auth/internal/repository/postgres"
	"github.com/velorhq/auth/internal/repository/redis"
	"github.com/velorhq/auth/internal/security"
)

type SessionService struct {
	userRepo      *postgres.UserRepository
	sessionRepo   *postgres.SessionRepository
	deviceRepo    *postgres.DeviceRepository
	sessionCache  *redis.SessionCache
	tokenService  *TokenService
	encryptionKey []byte
}

func NewSessionService(
	userRepo *postgres.UserRepository,
	sessionRepo *postgres.SessionRepository,
	deviceRepo *postgres.DeviceRepository,
	sessionCache *redis.SessionCache,
	tokenService *TokenService,
	encryptionKey []byte,
) *SessionService {
	return &SessionService{
		userRepo:      userRepo,
		sessionRepo:   sessionRepo,
		deviceRepo:    deviceRepo,
		sessionCache:  sessionCache,
		tokenService:  tokenService,
		encryptionKey: encryptionKey,
	}
}

// CreateSession creates a new session after successful authentication
func (s *SessionService) CreateSession(
	ctx context.Context,
	userID, deviceID uuid.UUID,
	ipAddress, userAgent string,
) (*dto.AuthSuccessResponse, error) {
	// Check device limit (max 5 concurrent devices)
	activeSessions, err := s.sessionRepo.CountActiveSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to count sessions: %w", err)
	}

	if activeSessions >= 5 {
		// Revoke oldest session
		if err := s.sessionRepo.RevokeOldestSession(ctx, userID); err != nil {
			return nil, fmt.Errorf("failed to revoke oldest session: %w", err)
		}
	}

	sessionID := uuid.New()

	// Generate tokens
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		fmt.Printf("failed to find user: %w\n", err)
		return nil, fmt.Errorf("failed to find user: %w", err)
	}

	accessToken, accessExpiry, err := s.tokenService.GenerateAccessToken(userID, sessionID, deviceID, user.Email, user.Phone)
	if err != nil {
		fmt.Printf("faiiled to generate access token: %w\n", err)
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	refreshToken, refreshExpiry, err := s.tokenService.GenerateRefreshToken(userID, sessionID)
	if err != nil {
		fmt.Printf("failed to generate refresh token: %w\n", err)
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	sharedSecret, secretExpiry, err := s.tokenService.GenerateSharedSecret()
	if err != nil {
		fmt.Printf("failed to generate shared secret: %w\n", err)
		return nil, fmt.Errorf("failed to generate shared secret: %w", err)
	}

	// Encrypt shared secret before storing
	encryptedSecret, err := security.EncryptAES([]byte(sharedSecret), s.encryptionKey)
	if err != nil {
		fmt.Printf("failed to encrypt shared secret: %w\n", err)
		return nil, fmt.Errorf("failed to encrypt shared secret: %w", err)
	}

	// Hash tokens for storage (we don't store raw tokens)
	accessTokenHash := hashToken(accessToken)
	refreshTokenHash := hashToken(refreshToken)

	// Create session
	session := &domain.Session{
		ID:                 sessionID,
		UserID:             userID,
		DeviceID:           deviceID,
		SharedSecret:       encryptedSecret,
		AccessToken:        accessTokenHash,
		RefreshToken:       refreshTokenHash,
		AccessTokenExpiry:  accessExpiry,
		RefreshTokenExpiry: refreshExpiry,
		SharedSecretExpiry: secretExpiry,
		IPAddress:          ipAddress,
		UserAgent:          userAgent,
		IsActive:           true,
		LastActivityAt:     time.Now(),
		CreatedAt:          time.Now(),
	}

	if err := s.sessionRepo.Create(ctx, session); err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	// Cache session in Redis for fast access
	if err := s.sessionCache.CacheSession(ctx, session); err != nil {
		// Log error but don't fail
		fmt.Printf("Failed to cache session: %v\n", err)
	}

	// Update device last seen
	if err := s.deviceRepo.UpdateLastSeen(ctx, deviceID, ipAddress, userAgent); err != nil {
		fmt.Printf("Failed to update device: %v\n", err)
	}

	// Get device info
	device, _ := s.deviceRepo.FindByID(ctx, deviceID)

	return &dto.AuthSuccessResponse{
		User: dto.UserResponse{
			ID:            user.ID.String(),
			Email:         user.Email,
			Phone:         user.Phone,
			KYCLevel:      user.KYCLevel,
			EmailVerified: user.EmailVerified,
			PhoneVerified: user.PhoneVerified,
			Country:       user.Country,
		},
		Session: dto.SessionInfo{
			ID:           session.ID.String(),
			DeviceID:     deviceID.String(),
			DeviceName:   device.DeviceName,
			LastActivity: session.LastActivityAt,
			CreatedAt:    session.CreatedAt,
		},
		DeviceID:              deviceID,
		AccessToken:           accessToken,
		RefreshToken:          refreshToken,
		SharedSecret:          sharedSecret,
		AccessTokenExpiresAt:  accessExpiry.Unix(),
		RefreshTokenExpiresAt: refreshExpiry.Unix(),
		SharedSecretExpiresAt: secretExpiry.Unix(),
	}, nil
}

// RefreshSession refreshes access token using refresh token
func (s *SessionService) RefreshSession(ctx context.Context, refreshTokenString string) (*dto.AuthSuccessResponse, error) {
	// Validate refresh token
	claims, err := s.tokenService.ValidateRefreshToken(refreshTokenString)
	if err != nil {
		return nil, errors.ErrInvalidToken
	}

	// Get session
	session, err := s.sessionRepo.FindByID(ctx, *claims.SessionID)
	if err != nil {
		return nil, errors.ErrSessionNotFound
	}

	// Check if session is active
	if !session.IsActive {
		return nil, errors.ErrSessionRevoked
	}

	// Verify refresh token hash matches
	tokenHash := hashToken(refreshTokenString)
	if !security.ConstantTimeCompare(tokenHash, session.RefreshToken) {
		return nil, errors.ErrInvalidToken
	}

	// Generate new access token
	user, err := s.userRepo.FindByID(ctx, session.UserID)
	if err != nil {
		return nil, fmt.Errorf("failed to find user: %w", err)
	}

	accessToken, accessExpiry, err := s.tokenService.GenerateAccessToken(
		session.UserID,
		session.ID,
		session.DeviceID,
		user.Email,
		user.Phone,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Update session
	session.AccessToken = hashToken(accessToken)
	session.AccessTokenExpiry = accessExpiry
	session.LastActivityAt = time.Now()

	if err := s.sessionRepo.Update(ctx, session); err != nil {
		return nil, fmt.Errorf("failed to update session: %w", err)
	}

	// Decrypt shared secret
	decryptedSecret, err := security.DecryptAES(session.SharedSecret, s.encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt shared secret: %w", err)
	}

	device, _ := s.deviceRepo.FindByID(ctx, session.DeviceID)

	return &dto.AuthSuccessResponse{
		User: dto.UserResponse{
			ID:            user.ID.String(),
			Email:         user.Email,
			Phone:         user.Phone,
			KYCLevel:      user.KYCLevel,
			EmailVerified: user.EmailVerified,
			PhoneVerified: user.PhoneVerified,
			Country:       user.Country,
		},
		Session: dto.SessionInfo{
			ID:           session.ID.String(),
			DeviceID:     session.DeviceID.String(),
			DeviceName:   device.DeviceName,
			LastActivity: session.LastActivityAt,
			CreatedAt:    session.CreatedAt,
		},
		DeviceID:              session.DeviceID,
		AccessToken:           accessToken,
		RefreshToken:          refreshTokenString,
		SharedSecret:          string(decryptedSecret),
		AccessTokenExpiresAt:  accessExpiry.Unix(),
		RefreshTokenExpiresAt: session.RefreshTokenExpiry.Unix(),
		SharedSecretExpiresAt: session.SharedSecretExpiry.Unix(),
	}, nil
}

// RevokeSession revokes a specific session
func (s *SessionService) RevokeSession(ctx context.Context, sessionID uuid.UUID) error {
	// Revoke in database
	if err := s.sessionRepo.RevokeSession(ctx, sessionID); err != nil {
		return fmt.Errorf("failed to revoke session: %w", err)
	}

	// Invalidate in cache
	if err := s.sessionCache.InvalidateSession(ctx, sessionID); err != nil {
		// Log error but don't fail
		fmt.Printf("Failed to invalidate session in cache: %v\n", err)
	}

	return nil
}
