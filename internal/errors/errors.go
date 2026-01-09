package errors

import (
	"errors"
	"net/http"
)

var (
	ErrUserAlreadyExists  = NewAppError("USER_ALREADY_EXISTS", "User already exists", http.StatusConflict)
	ErrInvalidCredentials = NewAppError("INVALID_CREDENTIALS", "Invalid email/phone or password", http.StatusUnauthorized)
	ErrAccountLocked      = NewAppError("ACCOUNT_LOCKED", "Account is locked due to multiple failed attempts", http.StatusLocked)
	ErrUserNotFound       = NewAppError("USER_NOT_FOUND", "User not found", http.StatusNotFound)
	ErrInvalidToken       = NewAppError("INVALID_TOKEN", "Invalid or expired token", http.StatusUnauthorized)
	ErrInvalidOTP         = NewAppError("INVALID_OTP", "Invalid OTP code", http.StatusUnauthorized)
	ErrOTPExpired         = NewAppError("OTP_EXPIRED", "OTP has expired", http.StatusUnauthorized)
	ErrOTPAlreadyUsed     = NewAppError("OTP_ALREADY_USED", "OTP has already been used", http.StatusBadRequest)
	ErrInvalidPasscode    = NewAppError("INVALID_PASSCODE", "Invalid passcode", http.StatusUnauthorized)
	ErrPasscodeNotSet     = NewAppError("PASSCODE_NOT_SET", "Passcode has not been set", http.StatusBadRequest)
	ErrTooManyRequests    = NewAppError("TOO_MANY_REQUESTS", "Too many requests, please try again later", http.StatusTooManyRequests)
	ErrTooManyAttempts    = NewAppError("TOO_MANY_ATTEMPTS", "Too many failed attempts", http.StatusTooManyRequests)
	ErrSessionNotFound    = NewAppError("SESSION_NOT_FOUND", "Session not found", http.StatusNotFound)
	ErrSessionRevoked     = NewAppError("SESSION_REVOKED", "Session has been revoked", http.StatusUnauthorized)
	ErrInvalidDeviceID    = NewAppError("INVALID_DEVICE_ID", "Invalid device ID", http.StatusBadRequest)
	ErrInvalidPhoneFormat = NewAppError("INVALID_PHONE_FORMAT", "Phone must be in E.164 format", http.StatusBadRequest)
)

type AppError struct {
	Code       string
	Message    string
	StatusCode int
}

func (e *AppError) Error() string {
	return e.Message
}

func NewAppError(code, message string, statusCode int) *AppError {
	return &AppError{
		Code:       code,
		Message:    message,
		StatusCode: statusCode,
	}
}

func IsAppError(err error) (*AppError, bool) {
	var appErr *AppError
	if errors.As(err, &appErr) {
		return appErr, true
	}
	return nil, false
}
