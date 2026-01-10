package domain

import (
	"time"

	"github.com/google/uuid"
)

type OTPRequest struct {
	RequestID uuid.UUID `json:"request_id"`
	UserID    uuid.UUID `json:"user_id"`
	Code      string    `json:"code"` // Not exposed in json
	Purpose   string    `json:"purpose"`
	Channel   string    `json:"channel"` // email or sms
	ExpiresAt time.Time `json:"expires_at"`
	Verified  bool      `json:"verified"`
	CreatedAt time.Time `json:"created_at"`
}
