package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

type AuthService struct {
	userRepo     *postgres.UserRepository
	sessionRepo  *postgres.SessionRepository
	deviceRepo   *postgres.DeviceRepository
	otpCache     *redis.OTPCache
	sessionCache *redis.SessionCache
	rateLimiter  *redis.RateLimiter
	tokenService *TokenService
	otpService   *OTPService
	notifier     *NotificationService
}

func NewAuthService(
	userRepo *postgres.UserRepository,
	sessionRepo *postgres.SessionRepository,
	deviceRepo *postgres.DeviceRepository,
	otpCache *redis.OTPCache,
	sessionCache *redis.SessionCache,
	rateLimiter *redis.RateLimiter,
	tokenService *TokenService,
	otpService *OTPService,
	notifier *NotificationService,
) *AuthService {
	return &AuthService{
		userRepo:     userRepo,
		sessionRepo:  sessionRepo,
		deviceRepo:   deviceRepo,
		otpCache:     otpCache,
		sessionCache: sessionCache,
		rateLimiter:  rateLimiter,
		tokenService: tokenService,
		otpService:   otpService,
		notifier:     notifier,
	}
}

// Register handles user registration
func (s *AuthService) Register(ctx context.Context, req dto.RegisterRequest, ipAddress string) (*dto.RegisterResponse, error) {
	// Rate limiting
	// Maxes out at 5 requests every 10 minutes
	if err := s.rateLimiter.CheckRateLimit(ctx, "register", ipAddress, 5, 10*time.Minute); err != nil {
		return nil, errors.ErrTooManyRequests
	}

	// Validate phone format (E.164)
	if !security.IsValidE164(req.Phone) {
		return nil, errors.ErrInvalidPhoneFormat
	}

	// Check if user already exists
	existingUser, _ := s.userRepo.FindByEmailOrPhone(ctx, req.Email, req.Phone)
	if existingUser != nil {
		return nil, errors.ErrUserAlreadyExists
	}

	// Hash password
	passwordHash, err := security.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Handle referral code if provided
	var referredBy *uuid.UUID
	if req.ReferralCode != "" {
		referrer, err := s.userRepo.FindByReferralCode(ctx, req.ReferralCode)
		if err == nil && referrer != nil {
			referredBy = &referrer.ID
		}
	}

	// Create user
	user := &domain.User{
		ID:            uuid.New(),
		Email:         req.Email,
		Phone:         req.Phone,
		PasswordHash:  passwordHash,
		KYCLevel:      0,
		EmailVerified: false,
		PhoneVerified: true, // Phone is primary, so we mark it verified initially
		Country:       security.DetectCountryFromPhone(req.Phone),
		ReferredBy:    referredBy,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Create device
	deviceID, err := uuid.Parse(req.DeviceID)
	if err != nil {
		return nil, errors.ErrInvalidDeviceID
	}

	device := &domain.Device{
		ID:            deviceID,
		UserID:        user.ID,
		DeviceName:    req.DeviceName,
		LastIPAddress: ipAddress,
		DeviceType:    "unknown",
		IsTrusted:     false,
		CreatedAt:     time.Now(),
		LastSeenAt:    time.Now(),
	}

	if err := s.deviceRepo.Create(ctx, device); err != nil {
		return nil, fmt.Errorf("failed to create device: %w", err)
	}

	// Send email verification
	s.notifier.SendEmailVerification(ctx, user.Email, user.ID)

	return &dto.RegisterResponse{
		UserID: user.ID.String(),
	}, nil
}

// Login handles user login and returns verification method
func (s *AuthService) Login(ctx context.Context, req dto.LoginRequest, ipAddress string) (*dto.LoginResponse, error) {
	// // Rate limiting
	if err := s.rateLimiter.CheckRateLimit(ctx, "login", ipAddress, 5, 10*time.Minute); err != nil {
		return nil, errors.ErrTooManyRequests
	}

	// Find user
	user, err := s.userRepo.FindByEmailOrPhone(ctx, req.Email, req.Phone)
	if err != nil {
		return nil, errors.ErrInvalidCredentials
	}

	// Check if account is locked
	if user.IsAccountLocked() {
		return nil, errors.ErrAccountLocked
	}

	// Verify password
	valid, err := security.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !valid {
		fmt.Printf("[LOGIN_SERVICE] Error: %w\n", err)
		// Increment failed attempts
		s.userRepo.IncrementFailedAttempts(ctx, user.ID)
		return nil, errors.ErrInvalidCredentials
	}

	// Reset failed attempts on successful password verification
	s.userRepo.ResetFailedAttempts(ctx, user.ID)

	// Determine verification method
	verificationMethod := "OTP"
	var requestID *uuid.UUID

	if user.HasPasscode() {
		verificationMethod = "PASSCODE"
	} else {
		// Generate and send OTP
		otpRequestID, err := s.otpService.GenerateAndSendOTP(ctx, user.ID, user.Phone, "login")
		if err != nil {
			return nil, fmt.Errorf("failed to generate OTP: %w", err)
		}
		requestID = &otpRequestID
	}

	// Generate verification token
	deviceID, _ := uuid.Parse(req.DeviceID)
	verificationToken, err := s.tokenService.GenerateVerificationToken(user.ID, deviceID, "login", verificationMethod)
	if err != nil {
		return nil, fmt.Errorf("failed to generate verification token: %w", err)
	}

	response := &dto.LoginResponse{
		VerificationMethod: verificationMethod,
		RequestID:          requestID.String(),
		VerificationToken:  verificationToken,
	}

	return response, nil
}

func (s *AuthService) VerifyEmail(ctx context.Context, token string) error {
	// Im tired, when I'm back I'll
	// 1 Validate the token from email_verification_tokens table
	// 2 Get the user ID from the token
	// 3 Mark email as verified
	// 4 Delete the token
	return nil
}

// RevokeAllUserSessions revokes all sessions for a user
func (s *AuthService) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	// Revoke in database
	if err := s.sessionRepo.RevokeAllUserSessions(ctx, userID); err != nil {
		return fmt.Errorf("failed to revoke sessions in database: %w", err)
	}

	// Invalidate in cache
	if err := s.sessionCache.InvalidateUserSessions(ctx, userID); err != nil {
		// Log error but don't fail
		fmt.Printf("Failed to invalidate sessions in cache: %v\n", err)
	}

	return nil
}

func hashToken(token string) string {
	h := sha256.New()
	h.Write([]byte(token))
	return hex.EncodeToString(h.Sum(nil))
}
