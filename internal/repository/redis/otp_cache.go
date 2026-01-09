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

type OTPCache struct {
	client *redis.Client
}

func NewOTPCache(client *redis.Client) *OTPCache {
	return &OTPCache{client: client}
}

// StoreOTP stores an OTP request in Redis
func (c *OTPCache) StoreOTP(ctx context.Context, otp *domain.OTPRequest) error {
	key := fmt.Sprintf("otp:%s", otp.RequestID.String())

	data, err := json.Marshal(otp)
	if err != nil {
		return fmt.Errorf("failed to marshal OTP: %w", err)
	}

	// Calculate TTL based on expiry
	ttl := time.Until(otp.ExpiresAt)
	if ttl <= 0 {
		return fmt.Errorf("OTP already expired")
	}

	err = c.client.Set(ctx, key, data, ttl).Err()
	if err != nil {
		return fmt.Errorf("failed to store OTP: %w", err)
	}

	return nil
}

// GetOTP retrieves an OTP request from Redis
func (c *OTPCache) GetOTP(ctx context.Context, requestID uuid.UUID) (*domain.OTPRequest, error) {
	key := fmt.Sprintf("otp:%s", requestID.String())

	data, err := c.client.Get(ctx, key).Bytes()
	if err == redis.Nil {
		return nil, fmt.Errorf("OTP not found or expired")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get OTP: %w", err)
	}

	var otp domain.OTPRequest
	if err := json.Unmarshal(data, &otp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal OTP: %w", err)
	}

	return &otp, nil
}

// DeleteOTP deletes an OTP request from Redis
func (c *OTPCache) DeleteOTP(ctx context.Context, requestID uuid.UUID) error {
	key := fmt.Sprintf("otp:%s", requestID.String())

	err := c.client.Del(ctx, key).Err()
	if err != nil {
		return fmt.Errorf("failed to delete OTP: %w", err)
	}

	return nil
}
