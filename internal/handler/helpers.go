package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/go-playground/validator/v10"
	"github.com/velorhq/auth/internal/errors"
	"github.com/velorhq/auth/pkg/response"
)

// Global validator instance
var validate *validator.Validate

func init() {
	validate = validator.New()
}

// handleServiceError converts service errors to HTTP responses
func handleServiceError(w http.ResponseWriter, err error) {
	if appErr, ok := errors.IsAppError(err); ok {
		response.Error(w, appErr.StatusCode, appErr.Code, appErr.Message)
		return
	}

	// Default to internal server error
	response.Error(w, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred")
}

// hashToken creates a SHA-256 hash of a token for storage
func hashToken(token string) string {
	h := sha256.New()
	h.Write([]byte(token))
	return hex.EncodeToString(h.Sum(nil))
}
