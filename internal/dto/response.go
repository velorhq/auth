package dto

import (
	"time"

	"github.com/google/uuid"
)

type APIResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   *ErrorInfo  `json:"error,omitempty"`
	Meta    interface{} `json:"meta,omitempty"`
}

type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type RegisterResponse struct {
	UserID string `json:"user_id"`
}

type LoginResponse struct {
	VerificationMethod string `json:"verification_method"`  // OTP or PASSCODE
	RequestID          string `json:"request_id,omitempty"` // Only for OTP
	VerificationToken  string `json:"verification_token"`
}

type AuthSuccessResponse struct {
	User                  UserResponse `json:"user"`
	Session               SessionInfo  `json:"session"`
	DeviceID              uuid.UUID    `json:"device_id"`
	AccessToken           string       `json:"access_token"`
	RefreshToken          string       `json:"refresh_token"`
	SharedSecret          string       `json:"shared_secret"`
	AccessTokenExpiresAt  int64        `json:"access_token_expires_at"`
	RefreshTokenExpiresAt int64        `json:"refresh_token_expires_at"`
	SharedSecretExpiresAt int64        `json:"shared_secret_expires_at"`
}

type UserResponse struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Phone         string `json:"phone"`
	KYCLevel      int    `json:"kyc_level"`
	EmailVerified bool   `json:"email_verified"`
	PhoneVerified bool   `json:"phone_verified"`
	Country       string `json:"country"`
}

type SessionInfo struct {
	ID           string    `json:"id"`
	DeviceID     string    `json:"device_id"`
	DeviceName   string    `json:"device_name"`
	LastActivity time.Time `json:"last_activity"`
	CreatedAt    time.Time `json:"created_at"`
}
