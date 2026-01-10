package dto

import "github.com/google/uuid"

type RegisterRequest struct {
	Email        string `json:"email" validate:"required,email"`
	Phone        string `json:"phone" validate:"required,e164"`
	Password     string `json:"password" validate:"required,min=8,max=128"`
	ReferralCode string `json:"referral_code"`
	DeviceID     string `json:"device_id" validate:"required,uuid"`
	DeviceName   string `json:"device_name" validate:"required,min=1,max=100"`
}

type LoginRequest struct {
	Email      string `json:"email" validate:"required,email"`
	Phone      string `json:"phone" validate:"required,e164"`
	Password   string `json:"password" validate:"required,min=8,max=128"`
	DeviceID   string `json:"device_id" validate:"required,uuid"`
	DeviceName string `json:"device_name" validate:"required,min=1,max=100"`
}

type VerifyOTPRequest struct {
	OTP       string    `json:"otp" validate:"required,len=6,numeric"`
	UserID    uuid.UUID `json:"user_id" validate:"required,uuid"`
	RequestID uuid.UUID `json:"request_id" validate:"required,uuid"`
	Purpose   string    `json:"purpose" validate:"required,oneof=login transaction password_reset email_verification"`
}

type VerifyPasscodeRequest struct {
	Passcode string    `json:"passcode" validate:"required,len=6,numeric"`
	UserID   uuid.UUID `json:"user_id" validate:"required,uuid"`
	Purpose  string    `json:"purpose" validate:"required,oneof=login transaction password_reset"`
}

type SetPasscodeRequest struct {
	Passcode        string `json:"passcode" validate:"required,len=6,numeric"`
	ConfirmPasscode string `json:"confirm_passcode" validate:"required,eqfield=Passcode"`
}

type ChangePasswordRequest struct {
	OldPassword     string `json:"old_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=8,max=128"`
	ConfirmPassword string `json:"confirm_password" validate:"required,eqfield=NewPassword"`
}

type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required_without=Phone,omitempty,email"`
	Phone string `json:"phone" validate:"required_without=Email,omitempty,e164"`
}

type ResetPasswordRequest struct {
	OTP         string `json:"otp" validate:"required,len=6,numeric"`
	RequestID   string `json:"request_id" validate:"required,uuid"`
	NewPassword string `json:"new_password" validate:"required,min=8,max=128"`
}

type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type VerifyEmailRequest struct {
	Token string `json:"token" validate:"required"`
}
