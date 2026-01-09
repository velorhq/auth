package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"github.com/velorhq/auth/internal/domain"
)

type SessionCache struct {
	client *redis.Client
}

func NewSessionCache(client *redis.Client) *SessionCache {
	return &SessionCache{client: client}
}

// CacheSession caches a session in Redis
func (c *SessionCache) CacheSession(ctx context.Context, session *domain.Session) error {
	// Store by session ID
	sessionKey := fmt.Sprintf("session:%s", session.ID.String())
	sessionData, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("failed to marshal session: %w", err)
	}

	ttl := time.Until(session.RefreshTokenExpiry)
	if ttl <= 0 {
		return fmt.Errorf("session already expired")
	}

	// Store session data
	err = c.client.Set(ctx, sessionKey, sessionData, ttl).Err()
	if err != nil {
		return fmt.Errorf("failed to cache session: %w", err)
	}

	// Store token hash to session ID mapping
	tokenHashKey := fmt.Sprintf("token_hash:%s", session.AccessToken)
	err = c.client.Set(ctx, tokenHashKey, session.ID.String(), time.Until(session.AccessTokenExpiry)).Err()
	if err != nil {
		return fmt.Errorf("failed to cache token hash: %w", err)
	}

	return nil
}

// GetSession retrieves a session from Redis by session ID
func (c *SessionCache) GetSession(ctx context.Context, sessionID uuid.UUID) (*domain.Session, error) {
	key := fmt.Sprintf("session:%s", sessionID.String())

	data, err := c.client.Get(ctx, key).Bytes()
	if err == redis.Nil {
		return nil, fmt.Errorf("session not found in cache")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	var session domain.Session
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}

	return &session, nil
}

// GetSessionByTokenHash retrieves a session by access token hash
func (c *SessionCache) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error) {
	// Get session ID from token hash
	tokenHashKey := fmt.Sprintf("token_hash:%s", tokenHash)
	sessionIDStr, err := c.client.Get(ctx, tokenHashKey).Result()
	if err == redis.Nil {
		return nil, fmt.Errorf("session not found for token")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session ID from token hash: %w", err)
	}

	sessionID, err := uuid.Parse(sessionIDStr)
	if err != nil {
		return nil, fmt.Errorf("invalid session ID: %w", err)
	}

	return c.GetSession(ctx, sessionID)
}

// InvalidateSession removes a session from cache
func (c *SessionCache) InvalidateSession(ctx context.Context, sessionID uuid.UUID) error {
	key := fmt.Sprintf("session:%s", sessionID.String())

	// Get session to get token hash
	session, err := c.GetSession(ctx, sessionID)
	if err == nil && session != nil {
		// Delete token hash mapping
		tokenHashKey := fmt.Sprintf("token_hash:%s", session.AccessToken)
		c.client.Del(ctx, tokenHashKey)
	}

	// Delete session
	err = c.client.Del(ctx, key).Err()
	if err != nil {
		return fmt.Errorf("failed to invalidate session: %w", err)
	}

	return nil
}

// InvalidateUserSessions removes all sessions for a user
func (c *SessionCache) InvalidateUserSessions(ctx context.Context, userID uuid.UUID) error {
	// Pattern to match all sessions for user
	pattern := fmt.Sprintf("session:*")

	var cursor uint64
	for {
		keys, nextCursor, err := c.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return fmt.Errorf("failed to scan sessions: %w", err)
		}

		for _, key := range keys {
			// Get session and check if it belongs to user
			data, err := c.client.Get(ctx, key).Bytes()
			if err != nil {
				continue
			}

			var session domain.Session
			if err := json.Unmarshal(data, &session); err != nil {
				continue
			}

			if session.UserID == userID {
				c.client.Del(ctx, key)
				// Also delete token hash
				tokenHashKey := fmt.Sprintf("token_hash:%s", session.AccessToken)
				c.client.Del(ctx, tokenHashKey)
			}
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	return nil
}

// UpdateSessionActivity updates last activity timestamp
func (c *SessionCache) UpdateSessionActivity(ctx context.Context, sessionID uuid.UUID) error {
	session, err := c.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}

	session.LastActivityAt = time.Now()

	return c.CacheSession(ctx, session)
}
