package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/velorhq/auth/internal/config"
	"github.com/velorhq/auth/internal/handler"
	"github.com/velorhq/auth/internal/repository/postgres"
	"github.com/velorhq/auth/internal/repository/redis"
	"github.com/velorhq/auth/internal/service"
	"github.com/velorhq/auth/pkg/database"
	"github.com/velorhq/auth/pkg/logger"
)

func main() {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize logger
	logger.Init(cfg.Server.Environment)

	// Connect to PostgreSQL
	db, err := database.NewPostgresConnection(cfg.Database)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	// Connect to Redis
	redisClient, err := database.NewRedisConnection(cfg.Redis)
	if err != nil {
		log.Fatalf("Failed to connect to Redis: %v", err)
	}
	defer redisClient.Close()

	// Initialize repositories
	userRepo := postgres.NewUserRepository(db)
	sessionRepo := postgres.NewSessionRepository(db)
	deviceRepo := postgres.NewDeviceRepository(db)

	otpCache := redis.NewOTPCache(redisClient)
	sessionCache := redis.NewSessionCache(redisClient)
	rateLimiter := redis.NewRateLimiter(redisClient)

	// Initialize services
	tokenService := service.NewTokenService(
		cfg.JWT.AccessSecret,
		cfg.JWT.RefreshSecret,
		cfg.JWT.VerifySecret,
	)

	notificationService := service.NewNotificationService(cfg.RabbitMQ)
	otpService := service.NewOTPService(otpCache, notificationService)
	passcodeService := service.NewPasscodeService(userRepo, rateLimiter)

	sessionService := service.NewSessionService(
		userRepo,
		sessionRepo,
		deviceRepo,
		sessionCache,
		tokenService,
		[]byte(cfg.Security.EncryptionKey),
	)

	authService := service.NewAuthService(
		userRepo,
		sessionRepo,
		deviceRepo,
		otpCache,
		sessionCache,
		rateLimiter,
		tokenService,
		otpService,
		notificationService,
	)

	// Initialize handlers
	authHandler := handler.NewAuthHandler(authService, sessionService)
	verificationHandler := handler.NewVerificationHandler(
		authService,
		otpService,
		passcodeService,
		sessionService,
		tokenService,
	)
	passwordHandler := handler.NewPasswordHandler(authService, userRepo, otpService)

	// Setup router
	router := mux.NewRouter()

	// Apply global middleware
	router.Use(handler.LoggingMiddleware)
	router.Use(handler.RecoveryMiddleware)
	router.Use(handler.CORSMiddleware)

	// Health check
	router.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}).Methods("GET")

	// Auth routes
	authRoutes := router.PathPrefix("/auth").Subrouter()
	authRoutes.HandleFunc("/register", authHandler.Register).Methods("POST")
	authRoutes.HandleFunc("/login", authHandler.Login).Methods("POST")
	authRoutes.HandleFunc("/refresh", authHandler.RefreshToken).Methods("POST")

	// Verification routes (require verification token)
	verifyRoutes := router.PathPrefix("/auth").Subrouter()
	verifyRoutes.Use(handler.VerificationTokenMiddleware(tokenService))
	verifyRoutes.HandleFunc("/otp/verify", verificationHandler.VerifyOTP).Methods("POST")
	verifyRoutes.HandleFunc("/passcode/verify", verificationHandler.VerifyPasscode).Methods("POST")

	// Protected routes (require access token)
	protectedRoutes := router.PathPrefix("/auth").Subrouter()
	protectedRoutes.Use(handler.AuthMiddleware(tokenService, sessionCache))
	protectedRoutes.Use(handler.HMACMiddleware(sessionCache))
	protectedRoutes.HandleFunc("/passcode/set", verificationHandler.SetPasscode).Methods("POST")
	protectedRoutes.HandleFunc("/password/change", passwordHandler.ChangePassword).Methods("POST")
	protectedRoutes.HandleFunc("/logout", authHandler.Logout).Methods("POST")

	// Password reset routes
	router.HandleFunc("/auth/password/forgot", passwordHandler.ForgotPassword).Methods("POST")
	router.HandleFunc("/auth/password/reset", passwordHandler.ResetPassword).Methods("POST")

	// Email verification
	router.HandleFunc("/auth/email/verify", authHandler.VerifyEmail).Methods("POST")

	// Create HTTP server
	srv := &http.Server{
		Addr:         ":" + cfg.Server.Port,
		Handler:      router,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in a goroutine
	go func() {
		logger.Info(fmt.Sprintf("Server starting on port %s", cfg.Server.Port))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("Server shutting down...")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	logger.Info("Server exited")
}
