package redis

import (
	"context"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
)

type RateLimiter struct {
	client *redis.Client
}

func NewRateLimiter(client *redis.Client) *RateLimiter {
	return &RateLimiter{client: client}
}

// CheckRateLimit checks if a rate limit has been exceeded
func (r *RateLimiter) CheckRateLimit(
	ctx context.Context,
	action,
	identifier string,
	limit int,
	window time.Duration,
) error {
	key := fmt.Sprintf("rate_limit:%s:%s", action, identifier)

	// Get current count
	count, err := r.client.Get(ctx, key).Int()
	if err != nil && err != redis.Nil {
		return fmt.Errorf("failed to get rate limit: %w", err)
	}

	if count >= limit {
		return fmt.Errorf("rate limit exceeded")
	}

	// Increment counter
	pipe := r.client.Pipeline()
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	_, err = pipe.Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to increment rate limit: %w", err)
	}

	return nil
}

// GetRateLimitCount gets the current count for a rate limit
func (r *RateLimiter) GetRateLimitCount(ctx context.Context, action, identifier string) (int, error) {
	key := fmt.Sprintf("rate_limit:%s:%s", action, identifier)

	count, err := r.client.Get(ctx, key).Int()
	if err == redis.Nil {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("failed to get rate limit count: %w", err)
	}

	return count, nil
}

// ResetRateLimit resets a rate limit counter
func (r *RateLimiter) ResetRateLimit(ctx context.Context, action, identifier string) error {
	key := fmt.Sprintf("rate_limit:%s:%s", action, identifier)

	err := r.client.Del(ctx, key).Err()
	if err != nil {
		return fmt.Errorf("failed to reset rate limit: %w", err)
	}

	return nil
}

// CheckAndIncrementWithExpiry is a more sophisticated rate limiter using sliding window
func (r *RateLimiter) CheckAndIncrementWithExpiry(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	now := time.Now().Unix()
	windowStart := now - int64(window.Seconds())

	// Remove old entries
	_, err := r.client.ZRemRangeByScore(ctx, key, "0", fmt.Sprintf("%d", windowStart)).Result()
	if err != nil {
		return false, fmt.Errorf("failed to clean old entries: %w", err)
	}

	// Count current entries in window
	count, err := r.client.ZCount(ctx, key, fmt.Sprintf("%d", windowStart), "+inf").Result()
	if err != nil {
		return false, fmt.Errorf("failed to count entries: %w", err)
	}

	if count >= int64(limit) {
		return false, nil // Rate limit exceeded
	}

	// Add new entry
	_, err = r.client.ZAdd(ctx, key, &redis.Z{
		Score:  float64(now),
		Member: fmt.Sprintf("%d", now),
	}).Result()
	if err != nil {
		return false, fmt.Errorf("failed to add entry: %w", err)
	}

	// Set expiry on the key
	r.client.Expire(ctx, key, window)

	return true, nil
}
