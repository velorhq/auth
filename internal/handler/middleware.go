package handler

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/repository/redis"
	"github.com/velorhq/auth/internal/security"
	"github.com/velorhq/auth/internal/service"
	"github.com/velorhq/auth/pkg/logger"
	"github.com/velorhq/auth/pkg/response"
)

type contextKey string

const (
	userIDKey    contextKey = "user_id"
	sessionIDKey contextKey = "session_id"
	claimsKey    contextKey = "claims"
)

// LoggingMiddleware logs all HTTP requests
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Create a custom response writer to capture status code
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(rw, r)

		logger.Info("HTTP Request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.statusCode,
			"duration", time.Since(start).Milliseconds(),
			"ip", getClientIP(r),
		)
	})
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// RecoveryMiddleware recovers from panics
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				logger.Error("Panic recovered", "error", err)
				response.Error(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// CORSMiddleware handles CORS
func CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Device-ID, X-HMAC-Signature, X-Timestamp")
		w.Header().Set("Access-Control-Expose-Headers", "X-Verification-Token")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// AuthMiddleware validates access token
func AuthMiddleware(tokenService *service.TokenService, sessionCache *redis.SessionCache) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract token from Authorization header
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				response.Error(w, http.StatusUnauthorized, "MISSING_TOKEN", "Authorization token required")
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || parts[0] != "Bearer" {
				response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN_FORMAT", "Invalid authorization format")
				return
			}

			tokenString := parts[1]

			// Validate token
			claims, err := tokenService.ValidateAccessToken(tokenString)
			if err != nil {
				response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid or expired token")
				return
			}

			// Verify token hash exists in session cache
			tokenHash := hashToken(tokenString)
			session, err := sessionCache.GetSessionByTokenHash(r.Context(), tokenHash)
			if err != nil || session == nil {
				response.Error(w, http.StatusUnauthorized, "SESSION_NOT_FOUND", "Session not found or expired")
				return
			}

			// Add claims to context
			ctx := context.WithValue(r.Context(), userIDKey, claims.UserID)
			ctx = context.WithValue(ctx, sessionIDKey, claims.SessionID)
			ctx = context.WithValue(ctx, claimsKey, claims)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// VerificationTokenMiddleware validates verification token
func VerificationTokenMiddleware(tokenService *service.TokenService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				response.Error(w, http.StatusUnauthorized, "MISSING_TOKEN", "Verification token required")
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || parts[0] != "Bearer" {
				response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN_FORMAT", "Invalid authorization format")
				return
			}

			tokenString := parts[1]

			claims, err := tokenService.ValidateVerificationToken(tokenString)
			if err != nil {
				response.Error(w, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid or expired verification token")
				return
			}

			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// HMACMiddleware validates HMAC signature for protected requests
func HMACMiddleware(sessionCache *redis.SessionCache) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip HMAC validation for GET requests
			if r.Method == "GET" {
				next.ServeHTTP(w, r)
				return
			}

			// Get session ID from context
			sessionIDVal := r.Context().Value(sessionIDKey)
			if sessionIDVal == nil {
				response.Error(w, http.StatusUnauthorized, "INVALID_SESSION", "Session not found")
				return
			}

			sessionID := sessionIDVal.(uuid.UUID)

			// Get shared secret from session
			session, err := sessionCache.GetSession(r.Context(), sessionID)
			if err != nil {
				response.Error(w, http.StatusUnauthorized, "SESSION_NOT_FOUND", "Session not found")
				return
			}

			// Extract HMAC signature and timestamp
			signature := r.Header.Get("X-HMAC-Signature")
			timestampStr := r.Header.Get("X-Timestamp")

			if signature == "" || timestampStr == "" {
				response.Error(w, http.StatusBadRequest, "MISSING_HMAC", "HMAC signature and timestamp required")
				return
			}

			timestamp, err := strconv.ParseInt(timestampStr, 10, 64)
			if err != nil {
				response.Error(w, http.StatusBadRequest, "INVALID_TIMESTAMP", "Invalid timestamp format")
				return
			}

			// Read request body
			body, err := io.ReadAll(r.Body)
			if err != nil {
				response.Error(w, http.StatusBadRequest, "INVALID_REQUEST", "Failed to read request body")
				return
			}
			defer r.Body.Close()

			// Validate HMAC
			if err := security.ValidateHMAC(session.SharedSecret, signature, timestamp, string(body)); err != nil {
				response.Error(w, http.StatusUnauthorized, "INVALID_HMAC", "Invalid HMAC signature")
				return
			}

			// Restore body for downstream handlers
			r.Body = io.NopCloser(strings.NewReader(string(body)))

			next.ServeHTTP(w, r)
		})
	}
}

// Helper functions to extract values from context
func GetUserID(ctx context.Context) (uuid.UUID, bool) {
	userID, ok := ctx.Value(userIDKey).(uuid.UUID)
	return userID, ok
}

func GetSessionID(ctx context.Context) (uuid.UUID, bool) {
	sessionID, ok := ctx.Value(sessionIDKey).(uuid.UUID)
	return sessionID, ok
}
