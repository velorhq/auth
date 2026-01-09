package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/errors"
	"github.com/velorhq/auth/internal/repository/postgres"
	"github.com/velorhq/auth/internal/repository/redis"
	"github.com/velorhq/auth/internal/security"
)

type PasscodeService struct {
	userRepo    *postgres.UserRepository
	rateLimiter *redis.RateLimiter
}

func NewPasscodeService(userRepo *postgres.UserRepository, rateLimiter *redis.RateLimiter) *PasscodeService {
	return &PasscodeService{
		userRepo:    userRepo,
		rateLimiter: rateLimiter,
	}
}

// SetPasscode sets a new passcode for a user
func (s *PasscodeService) SetPasscode(ctx context.Context, userID uuid.UUID, passcode string) error {
	// Hash passcode
	passcodeHash, err := security.HashPassword(passcode)
	if err != nil {
		return fmt.Errorf("failed to hash passcode: %w", err)
	}

	// Update user
	if err := s.userRepo.UpdatePasscode(ctx, userID, passcodeHash); err != nil {
		return fmt.Errorf("failed to update passcode: %w", err)
	}

	return nil
}

// VerifyPasscode verifies a passcode for a user
func (s *PasscodeService) VerifyPasscode(ctx context.Context, userID uuid.UUID, passcode string) error {
	// Rate limiting to prevent brute force
	key := fmt.Sprintf("passcode:%s", userID.String())
	if err := s.rateLimiter.CheckRateLimit(ctx, key, userID.String(), 5, time.Hour); err != nil {
		return errors.ErrTooManyAttempts
	}

	// Get user
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		return errors.ErrUserNotFound
	}

	// Check if passcode is set
	if !user.HasPasscode() {
		return errors.ErrPasscodeNotSet
	}

	// Verify passcode
	valid, err := security.VerifyPassword(passcode, *user.PasscodeHash)
	if err != nil || !valid {
		return errors.ErrInvalidPasscode
	}

	return nil
}
