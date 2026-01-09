package domain

import (
	"time"

	"github.com/google/uuid"
)

type Session struct {
	ID                 uuid.UUID  `json:"id" db:"id"`
	UserID             uuid.UUID  `json:"user_id" db:"user_id"`
	DeviceID           uuid.UUID  `json:"device_id" db:"device_id"`
	SharedSecret       string     `json:"-" db:"shared_secret"` // Encrypted in DB
	AccessToken        string     `json:"-" db:"access_token_hash"`
	RefreshToken       string     `json:"-" db:"refresh_token_hash"`
	AccessTokenExpiry  time.Time  `json:"access_token_expires_at" db:"access_token_expiry"`
	RefreshTokenExpiry time.Time  `json:"refresh_token_expires_at" db:"refresh_token_expires_at"`
	SharedSecretExpiry time.Time  `json:"shared_secret_expires_at" db:"shared_secret_expiry"`
	IPAddress          string     `json:"-" db:"ip_address"`
	UserAgent          string     `json:"-" db:"user_agent"`
	IsActive           bool       `json:"-" db:"is_active"`
	LastActivityAt     time.Time  `json:"-" db:"last_activity_at"`
	CreatedAt          time.Time  `json:"created_at" db:"created_at"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty" db:"revoked_at"`
}
