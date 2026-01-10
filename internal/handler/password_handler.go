package handler

import (
	"encoding/json"
	"net/http"

	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/dto"
	"github.com/velorhq/auth/internal/repository/postgres"
	"github.com/velorhq/auth/internal/security"
	"github.com/velorhq/auth/internal/service"
	"github.com/velorhq/auth/pkg/response"
)

type PasswordHandler struct {
	authService *service.AuthService
	userRepo    *postgres.UserRepository
	otpService  *service.OTPService
}

func NewPasswordHandler(
	authService *service.AuthService,
	userRepo *postgres.UserRepository,
	otpService *service.OTPService,
) *PasswordHandler {
	return &PasswordHandler{
		authService: authService,
		userRepo:    userRepo,
		otpService:  otpService,
	}
}

// ForgotPassword initiates password reset flow
func (h *PasswordHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req dto.ForgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	// Find user
	user, err := h.userRepo.FindByEmailOrPhone(r.Context(), req.Email, req.Phone)
	if err != nil {
		// Don't reveal if user exists
		response.Success(w, http.StatusOK, map[string]string{
			"message": "If the account exists, a reset code will be sent",
		}, nil)
		return
	}

	// Generate and send OTP
	requestID, err := h.otpService.GenerateAndSendOTP(r.Context(), user.ID, user.Phone, "password_reset")
	if err != nil {
		response.Error(w, http.StatusInternalServerError, "OTP_GENERATION_FAILED", "Failed to generate OTP")
		return
	}

	response.Success(w, http.StatusOK, map[string]interface{}{
		"request_id": requestID,
		"message":    "Reset code sent",
	}, nil)
}

// ResetPassword resets password using OTP
func (h *PasswordHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req dto.ResetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	requestID, _ := uuid.Parse(req.RequestID)

	// Get OTP details
	otpRequest, err := h.otpService.GetOTP(r.Context(), requestID)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_OTP", "Invalid or expired OTP")
		return
	}

	// Verify OTP
	if err := h.otpService.VerifyOTP(r.Context(), requestID, otpRequest.UserID, req.OTP); err != nil {
		handleServiceError(w, err)
		return
	}

	// Update password
	passwordHash, err := security.HashPassword(req.NewPassword)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, "HASH_FAILED", "Failed to process password")
		return
	}

	if err := h.userRepo.UpdatePassword(r.Context(), otpRequest.UserID, passwordHash); err != nil {
		response.Error(w, http.StatusInternalServerError, "UPDATE_FAILED", "Failed to update password")
		return
	}

	// Revoke all sessions for security
	h.authService.RevokeAllUserSessions(r.Context(), otpRequest.UserID)

	response.Success(w, http.StatusOK, map[string]bool{"success": true}, nil)
}

// ChangePassword changes password (requires authentication)
func (h *PasswordHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserID(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "UNAUTHORIZED", "User not authenticated")
		return
	}

	var req dto.ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	if err := validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	// Verify old password
	user, err := h.userRepo.FindByID(r.Context(), userID)
	if err != nil {
		response.Error(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found")
		return
	}

	valid, err := security.VerifyPassword(req.OldPassword, user.PasswordHash)
	if err != nil || !valid {
		response.Error(w, http.StatusUnauthorized, "INVALID_PASSWORD", "Current password is incorrect")
		return
	}

	// Update password
	passwordHash, err := security.HashPassword(req.NewPassword)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, "HASH_FAILED", "Failed to process password")
		return
	}

	if err := h.userRepo.UpdatePassword(r.Context(), userID, passwordHash); err != nil {
		response.Error(w, http.StatusInternalServerError, "UPDATE_FAILED", "Failed to update password")
		return
	}

	response.Success(w, http.StatusOK, map[string]bool{"success": true}, nil)
}
