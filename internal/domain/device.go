package domain

import (
	"time"

	"github.com/google/uuid"
)

type Device struct {
	ID			uuid.UUID `json:"id" db:"id"`
	UserID		uuid.UUID `json:"user_id" db:"user_id"`
	DeviceName	string	  `json:"device_name" db:"device_name"`
	DeviceType	string	  `json:"device_type"  db:"device_type"` // mobile, web, desktop
	LastIPAddress string  `json:"-" db:"last_ip_address"`
	LastUserAgent string `json:"-" db:"last_user_agent"`
	IsTrusted   bool `json:"is_trusted" db:"is_trusted"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at" db:"last_seen_at"`
}
