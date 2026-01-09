package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/velorhq/auth/internal/domain"
	"github.com/velorhq/auth/internal/errors"
)

type SessionRepository struct {
	db *sqlx.DB
}

func NewSessionRepository(db *sqlx.DB) *SessionRepository {
	return &SessionRepository{db: db}
}

// Create creates a new session
func (r *SessionRepository) Create(ctx context.Context, session *domain.Session) error {
	query := `
		INSERT INTO sessions (
			id, user_id, device_id, shared_secret, access_token_hash,
			refresh_token_hash, access_token_expiry, refresh_token_expiry,
			shared_secret_expiry, ip_address, user_agent, is_active,
			last_activity_at, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
		)
	`

	_, err := r.db.ExecContext(
		ctx, query,
		session.ID, session.UserID, session.DeviceID, session.SharedSecret,
		session.AccessToken, session.RefreshToken, session.AccessTokenExpiry,
		session.RefreshTokenExpiry, session.SharedSecretExpiry, session.IPAddress,
		session.UserAgent, session.IsActive, session.LastActivityAt, session.CreatedAt,
	)

	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}

	return nil
}

// FindByID finds a session by ID
func (r *SessionRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.Session, error) {
	var session domain.Session
	query := `
		SELECT id, user_id, device_id, shared_secret, access_token_hash,
			   refresh_token_hash, access_token_expiry, refresh_token_expiry,
			   shared_secret_expiry, ip_address, user_agent, is_active,
			   last_activity_at, created_at, revoked_at
		FROM sessions
		WHERE id = $1
	`

	err := r.db.GetContext(ctx, &session, query, id)
	if err == sql.ErrNoRows {
		return nil, errors.ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find session: %w", err)
	}

	return &session, nil
}

// FindByRefreshTokenHash finds a session by refresh token hash
func (r *SessionRepository) FindByRefreshTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error) {
	var session domain.Session
	query := `
		SELECT id, user_id, device_id, shared_secret, access_token_hash,
			   refresh_token_hash, access_token_expiry, refresh_token_expiry,
			   shared_secret_expiry, ip_address, user_agent, is_active,
			   last_activity_at, created_at, revoked_at
		FROM sessions
		WHERE refresh_token_hash = $1 AND is_active = true
	`

	err := r.db.GetContext(ctx, &session, query, tokenHash)
	if err == sql.ErrNoRows {
		return nil, errors.ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find session by token: %w", err)
	}

	return &session, nil
}

// Update updates a session
func (r *SessionRepository) Update(ctx context.Context, session *domain.Session) error {
	query := `
		UPDATE sessions
		SET access_token_hash = $1, access_token_expiry = $2,
		    last_activity_at = $3
		WHERE id = $4
	`

	_, err := r.db.ExecContext(
		ctx, query,
		session.AccessToken, session.AccessTokenExpiry,
		session.LastActivityAt, session.ID,
	)

	if err != nil {
		return fmt.Errorf("failed to update session: %w", err)
	}

	return nil
}

// CountActiveSessionsByUser counts active sessions for a user
func (r *SessionRepository) CountActiveSessionsByUser(ctx context.Context, userID uuid.UUID) (int, error) {
	var count int
	query := `
		SELECT COUNT(*)
		FROM sessions
		WHERE user_id = $1 AND is_active = true
	`

	err := r.db.GetContext(ctx, &count, query, userID)
	if err != nil {
		return 0, fmt.Errorf("failed to count sessions: %w", err)
	}

	return count, nil
}

// RevokeOldestSession revokes the oldest session for a user
func (r *SessionRepository) RevokeOldestSession(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE sessions
		SET is_active = false, revoked_at = $1
		WHERE id = (
			SELECT id
			FROM sessions
			WHERE user_id = $2 AND is_active = true
			ORDER BY created_at ASC
			LIMIT 1
		)
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to revoke oldest session: %w", err)
	}

	return nil
}

// RevokeSession revokes a specific session
func (r *SessionRepository) RevokeSession(ctx context.Context, sessionID uuid.UUID) error {
	query := `
		UPDATE sessions
		SET is_active = false, revoked_at = $1
		WHERE id = $2
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), sessionID)
	if err != nil {
		return fmt.Errorf("failed to revoke session: %w", err)
	}

	return nil
}

// RevokeAllUserSessions revokes all sessions for a user
func (r *SessionRepository) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	query := `
		UPDATE sessions
		SET is_active = false, revoked_at = $1
		WHERE user_id = $2 AND is_active = true
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("failed to revoke all user sessions: %w", err)
	}

	return nil
}

// GetActiveSessionsByUser gets all active sessions for a user
func (r *SessionRepository) GetActiveSessionsByUser(ctx context.Context, userID uuid.UUID) ([]domain.Session, error) {
	var sessions []domain.Session
	query := `
		SELECT id, user_id, device_id, shared_secret, access_token_hash,
			   refresh_token_hash, access_token_expiry, refresh_token_expiry,
			   shared_secret_expiry, ip_address, user_agent, is_active,
			   last_activity_at, created_at, revoked_at
		FROM sessions
		WHERE user_id = $1 AND is_active = true
		ORDER BY created_at DESC
	`

	err := r.db.SelectContext(ctx, &sessions, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get active sessions: %w", err)
	}

	return sessions, nil
}

// CleanupExpiredSessions removes expired sessions
func (r *SessionRepository) CleanupExpiredSessions(ctx context.Context) error {
	query := `
		UPDATE sessions
		SET is_active = false, revoked_at = NOW()
		WHERE is_active = true 
		  AND refresh_token_expiry < NOW()
	`

	_, err := r.db.ExecContext(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired sessions: %w", err)
	}

	return nil
}
