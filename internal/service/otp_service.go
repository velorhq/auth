package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/domain"
	"github.com/velorhq/auth/internal/errors"
	"github.com/velorhq/auth/internal/repository/redis"
	"github.com/velorhq/auth/internal/security"
)

type OTPService struct {
	otpCache *redis.OTPCache
	notifier *NotificationService
}

func NewOTPService(otpCache *redis.OTPCache, notifier *NotificationService) *OTPService {
	return &OTPService{
		otpCache: otpCache,
		notifier: notifier,
	}
}

// GenerateAndSendOTP generates and sends an OTP via SMS
func (s *OTPService) GenerateAndSendOTP(ctx context.Context, userID uuid.UUID, phone, purpose string) (uuid.UUID, error) {
	// Generate OTP code
	otpCode, err := security.GenerateOTP()
	if err != nil {
		return uuid.Nil, fmt.Errorf("failed to generate OTP: %w", err)
	}

	// Get the SHA256 hash of the OTP code. This is what is stored
	hashedOtpCode := getSha256Hash(otpCode)

	requestID := uuid.New()
	expiresAt := time.Now().Add(5 * time.Minute)

	otpRequest := &domain.OTPRequest{
		RequestID: requestID,
		UserID:    userID,
		Code:      hashedOtpCode,
		Purpose:   purpose,
		Channel:   "sms",
		ExpiresAt: expiresAt,
		Verified:  false,
		CreatedAt: time.Now(),
	}

	// Store in Redis
	if err := s.otpCache.StoreOTP(ctx, otpRequest); err != nil {
		return uuid.Nil, fmt.Errorf("failed to store OTP: %w", err)
	}

	// Send OTP via SMS (async via RabbitMQ)
	if err := s.notifier.SendOTPSMS(ctx, phone, otpCode); err != nil {
		// Log error but don't fail the request
		fmt.Printf("Failed to send OTP SMS: %v\n", err)
	}

	return requestID, nil
}

func (s *OTPService) GetOTP(ctx context.Context, requestID uuid.UUID) (*domain.OTPRequest, error) {
	return s.otpCache.GetOTP(ctx, requestID)
}

// VerifyOTP verifies an OTP code
func (s *OTPService) VerifyOTP(ctx context.Context, requestID uuid.UUID, userID uuid.UUID, code string) error {
	otpRequest, err := s.otpCache.GetOTP(ctx, requestID)
	if err != nil {
		return errors.ErrInvalidOTP
	}

	// Check if already verified
	if otpRequest.Verified {
		return errors.ErrOTPAlreadyUsed
	}

	// Check expiration
	if time.Now().After(otpRequest.ExpiresAt) {
		return errors.ErrOTPExpired
	}

	// Verify user ID matches
	if otpRequest.UserID != userID {
		return errors.ErrInvalidOTP
	}

	// Constant-time comparison to prevent timing attacks
	if !security.ConstantTimeCompare(getSha256Hash(code), otpRequest.Code) {
		return errors.ErrInvalidOTP
	}

	// Mark as verified
	otpRequest.Verified = true
	if err := s.otpCache.StoreOTP(ctx, otpRequest); err != nil {
		return fmt.Errorf("failed to mark OTP as verified: %w", err)
	}

	return nil
}
