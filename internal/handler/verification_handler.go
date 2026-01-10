package handler

import (
	"encoding/json"
	"net"
	"net/http"

	"github.com/velorhq/auth/internal/dto"
	"github.com/velorhq/auth/internal/service"
	"github.com/velorhq/auth/pkg/response"
)

type VerificationHandler struct {
	authService     *service.AuthService
	otpService      *service.OTPService
	passcodeService *service.PasscodeService
	sessionService  *service.SessionService
	tokenService    *service.TokenService
}

func NewVerificationHandler(
	authService *service.AuthService,
	otpService *service.OTPService,
	passcodeService *service.PasscodeService,
	sessionService *service.SessionService,
	tokenService *service.TokenService,
) *VerificationHandler {
	return &VerificationHandler{
		authService:     authService,
		otpService:      otpService,
		passcodeService: passcodeService,
		sessionService:  sessionService,
		tokenService:    tokenService,
	}
}

// VerifyOTP handles OTP verification
func (h *VerificationHandler) VerifyOTP(w http.ResponseWriter, r *http.Request) {
	var req dto.VerifyOTPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	if err := validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	// Extract and validate verification token from Authorization header
	verificationToken := extractToken(r)
	claims, err := h.tokenService.ValidateVerificationToken(verificationToken)
	if err != nil {
		response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid verification token")
		return
	}

	// Verify purpose and method match
	if claims.Purpose != req.Purpose {
		response.Error(w, http.StatusBadRequest, "INVALID_PURPOSE", "Purpose mismatch")
		return
	}

	if claims.VerificationMethod != "OTP" {
		response.Error(w, http.StatusBadRequest, "INVALID_METHOD", "Expected OTP verification")
		return
	}

	// Verify OTP
	if err := h.otpService.VerifyOTP(r.Context(), req.RequestID, req.UserID, req.OTP); err != nil {
		handleServiceError(w, err)
		return
	}

	// If purpose is login, create session
	if req.Purpose == "login" {
		ipAddress := getClientIP(r)
		userAgent := r.UserAgent()

		session, err := h.sessionService.CreateSession(r.Context(), req.UserID, *claims.DeviceID, ipAddress, userAgent)
		if err != nil {
			handleServiceError(w, err)
			return
		}

		response.Success(w, http.StatusOK, session, nil)
		return
	}

	// For other purposes, just return success
	response.Success(w, http.StatusOK, map[string]bool{"verified": true}, nil)
}

// VerifyPasscode handles passcode verification
func (h *VerificationHandler) VerifyPasscode(w http.ResponseWriter, r *http.Request) {
	var req dto.VerifyPasscodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	if err := validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	// Extract and validate verification token
	verificationToken := extractToken(r)
	claims, err := h.tokenService.ValidateVerificationToken(verificationToken)
	if err != nil {
		response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid verification token")
		return
	}

	if claims.Purpose != req.Purpose || claims.VerificationMethod != "PASSCODE" {
		response.Error(w, http.StatusBadRequest, "INVALID_VERIFICATION", "Invalid verification context")
		return
	}

	// Verify passcode
	if err := h.passcodeService.VerifyPasscode(r.Context(), req.UserID, req.Passcode); err != nil {
		handleServiceError(w, err)
		return
	}

	// If purpose is login, create session
	if req.Purpose == "login" {
		ipAddress := getClientIP(r)
		userAgent := r.UserAgent()

		session, err := h.sessionService.CreateSession(r.Context(), req.UserID, *claims.DeviceID, ipAddress, userAgent)
		if err != nil {
			handleServiceError(w, err)
			return
		}

		response.Success(w, http.StatusOK, session, nil)
		return
	}

	response.Success(w, http.StatusOK, map[string]bool{"verified": true}, nil)
}

// SetPasscode handles setting a new passcode
func (h *VerificationHandler) SetPasscode(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserID(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "UNAUTHORIZED", "User not authenticated")
		return
	}

	var req dto.SetPasscodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request body")
		return
	}

	if err := validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	if err := h.passcodeService.SetPasscode(r.Context(), userID, req.Passcode); err != nil {
		handleServiceError(w, err)
		return
	}

	response.Success(w, http.StatusOK, map[string]bool{"success": true}, nil)
}

// Helper functions
func getClientIP(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		return forwarded
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}

	ip := net.ParseIP(host)

	// handle loopback ip's for testing
	if ip.IsLoopback() && ip.To4() == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}

	return ip.String()
}

func extractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && auth[:7] == "Bearer " {
		return auth[7:]
	}
	return ""
}
