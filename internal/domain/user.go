package domain

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID             uuid.UUID  `json:"id" db:"id"`
	Email          string     `json:"email" db:"email"`
	Phone          string     `json:"phone" db:"phone"`
	PasswordHash   string     `json:"-" db:"password_hash"`
	PasscodeHash   *string    `json:"-" db:"passcode_hash"` // NULL if not set
	KYCLevel       int        `json:"kyc_level" db:"kyc_level"`
	EmailVerified  bool       `json:"email_verified" db:"email_verified"`
	PhoneVerified  bool       `json:"phone_verified" db:"phone_verified"`
	Country        string     `json:"country" db:"country"`
	IsLocked       bool       `json:"-" db:"is_locked"`
	FailedAttempts int        `json:"-" db:"failed_attempts"`
	LastFailedAt   *time.Time `json:"-" db:"last_failed_at"`
	ReferredBy     *uuid.UUID `json:"-" db:"referred_by"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
}

// HasPasscode checks if a user has set a passcode
func (u *User) HasPasscode() bool {
	return u.PasscodeHash != nil && *u.PasscodeHash != ""
}

// IsAccountLocked checks if an account is locked
func (u *User) IsAccountLocked() bool {
	return u.IsLocked
}
