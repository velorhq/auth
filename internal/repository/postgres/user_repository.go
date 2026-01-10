package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/velorhq/auth/internal/domain"
	"github.com/velorhq/auth/internal/errors"
	"github.com/velorhq/auth/pkg/logger"
)

type UserRepository struct {
	db *sqlx.DB
}

func NewUserRepository(db *sqlx.DB) *UserRepository {
	return &UserRepository{db: db}
}

// Create creates a new user
func (r *UserRepository) Create(ctx context.Context, user *domain.User) error {
	query := `
		INSERT INTO users (
			id, email, phone, password_hash, kyc_level, 
			email_verified, phone_verified, country, referred_by,
			created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
		)
	`

	_, err := r.db.ExecContext(
		ctx, query,
		user.ID, user.Email, user.Phone, user.PasswordHash, user.KYCLevel,
		user.EmailVerified, user.PhoneVerified, user.Country, user.ReferredBy,
		user.CreatedAt, user.UpdatedAt,
	)

	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	return nil
}

// FindByID finds a user by ID
func (r *UserRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	if r == nil {
		panic("UserRepository is nil")
	}
	if r.db == nil {
		panic("UserRepository.db is nil")
	}

	logger.Info("Inside here")
	var user domain.User
	query := `
		SELECT id, email, phone, password_hash, passcode_hash, kyc_level,
			   email_verified, phone_verified, country, is_locked, 
			   failed_attempts, last_failed_at, referred_by, 
			   created_at, updated_at
		FROM users
		WHERE id = $1
	`

	err := r.db.GetContext(ctx, &user, query, id)
	if err == sql.ErrNoRows {
		return nil, errors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find user: %w", err)
	}

	return &user, nil
}

// FindByEmail finds a user by email
func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	var user domain.User
	query := `
		SELECT id, email, phone, password_hash, passcode_hash, kyc_level,
			   email_verified, phone_verified, country, is_locked, 
			   failed_attempts, last_failed_at, referred_by, 
			   created_at, updated_at
		FROM users
		WHERE email = $1
	`

	err := r.db.GetContext(ctx, &user, query, email)
	if err == sql.ErrNoRows {
		return nil, errors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find user by email: %w", err)
	}

	return &user, nil
}

// FindByPhone finds a user by phone
func (r *UserRepository) FindByPhone(ctx context.Context, phone string) (*domain.User, error) {
	var user domain.User
	query := `
		SELECT id, email, phone, password_hash, passcode_hash, kyc_level,
			   email_verified, phone_verified, country, is_locked, 
			   failed_attempts, last_failed_at, referred_by, 
			   created_at, updated_at
		FROM users
		WHERE phone = $1
	`

	err := r.db.GetContext(ctx, &user, query, phone)
	if err == sql.ErrNoRows {
		return nil, errors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find user by phone: %w", err)
	}

	return &user, nil
}

// FindByEmailOrPhone finds a user by email or phone
func (r *UserRepository) FindByEmailOrPhone(ctx context.Context, email, phone string) (*domain.User, error) {
	var user domain.User
	query := `
		SELECT id, email, phone, password_hash, passcode_hash, kyc_level,
			   email_verified, phone_verified, country, is_locked, 
			   failed_attempts, last_failed_at, referred_by, 
			   created_at, updated_at
		FROM users
		WHERE email = $1 OR phone = $2
		LIMIT 1
	`

	err := r.db.GetContext(ctx, &user, query, email, phone)
	if err == sql.ErrNoRows {
		return nil, errors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find user: %w", err)
	}

	return &user, nil
}

// FindByReferralCode finds a user by referral code
func (r *UserRepository) FindByReferralCode(ctx context.Context, code string) (*domain.User, error) {
	var user domain.User
	query := `
		SELECT id, email, phone, password_hash, passcode_hash, kyc_level,
			   email_verified, phone_verified, country, is_locked, 
			   failed_attempts, last_failed_at, referred_by, 
			   created_at, updated_at
		FROM users
		WHERE referral_code = $1
	`

	err := r.db.GetContext(ctx, &user, query, code)
	if err == sql.ErrNoRows {
		return nil, errors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find user by referral code: %w", err)
	}

	return &user, nil
}

// UpdatePassword updates a user's password
func (r *UserRepository) UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	query := `
		UPDATE users
		SET password_hash = $1, updated_at = $2, failed_attempts = 0
		WHERE id = $3
	`

	result, err := r.db.ExecContext(ctx, query, passwordHash, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rows == 0 {
		return errors.ErrUserNotFound
	}

	return nil
}

// UpdatePasscode updates a user's passcode
func (r *UserRepository) UpdatePasscode(ctx context.Context, userID uuid.UUID, passcodeHash string) error {
	query := `
		UPDATE users
		SET passcode_hash = $1, updated_at = $2
		WHERE id = $3
	`

	result, err := r.db.ExecContext(ctx, query, passcodeHash, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to update passcode: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rows == 0 {
		return errors.ErrUserNotFound
	}

	return nil
}

// IncrementFailedAttempts increments failed login attempts
func (r *UserRepository) IncrementFailedAttempts(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET failed_attempts = failed_attempts + 1,
		    last_failed_at = $1,
		    is_locked = CASE WHEN failed_attempts + 1 >= 10 THEN true ELSE is_locked END,
		    updated_at = $1
		WHERE id = $2
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to increment failed attempts: %w", err)
	}

	return nil
}

// ResetFailedAttempts resets failed login attempts
func (r *UserRepository) ResetFailedAttempts(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET failed_attempts = 0, last_failed_at = NULL, updated_at = $1
		WHERE id = $2
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to reset failed attempts: %w", err)
	}

	return nil
}

// VerifyEmail marks email as verified
func (r *UserRepository) VerifyEmail(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE users
		SET email_verified = true, updated_at = $1
		WHERE id = $2
	`

	result, err := r.db.ExecContext(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to verify email: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rows == 0 {
		return errors.ErrUserNotFound
	}

	return nil
}

// UpdateKYCLevel updates user's KYC level
func (r *UserRepository) UpdateKYCLevel(ctx context.Context, userID uuid.UUID, level int) error {
	query := `
		UPDATE users
		SET kyc_level = $1, updated_at = $2
		WHERE id = $3
	`

	_, err := r.db.ExecContext(ctx, query, level, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to update KYC level: %w", err)
	}

	return nil
}
