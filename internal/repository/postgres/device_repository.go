package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/velorhq/auth/internal/domain"
)

type DeviceRepository struct {
	db *sqlx.DB
}

func NewDeviceRepository(db *sqlx.DB) *DeviceRepository {
	return &DeviceRepository{db: db}
}

// Create creates a new device
func (r *DeviceRepository) Create(ctx context.Context, device *domain.Device) error {
	query := `
		INSERT INTO devices (
			id, user_id, device_name, device_type, last_ip_address,
			last_user_agent, is_trusted, created_at, last_seen_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9
		)
		ON CONFLICT (id) DO UPDATE
		SET device_name = EXCLUDED.device_name,
		    last_ip_address = EXCLUDED.last_ip_address,
		    last_user_agent = EXCLUDED.last_user_agent,
		    last_seen_at = EXCLUDED.last_seen_at
	`

	_, err := r.db.ExecContext(
		ctx, query,
		device.ID, device.UserID, device.DeviceName, device.DeviceType,
		device.LastIPAddress, device.LastUserAgent, device.IsTrusted,
		device.CreatedAt, device.LastSeenAt,
	)

	if err != nil {
		return fmt.Errorf("failed to create device: %w", err)
	}

	return nil
}

// FindByID finds a device by ID
func (r *DeviceRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.Device, error) {
	var device domain.Device
	query := `
		SELECT id, user_id, device_name, device_type, last_ip_address,
			   last_user_agent, is_trusted, created_at, last_seen_at
		FROM devices
		WHERE id = $1
	`

	err := r.db.GetContext(ctx, &device, query, id)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("device not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find device: %w", err)
	}

	return &device, nil
}

// FindByUserID finds all devices for a user
func (r *DeviceRepository) FindByUserID(ctx context.Context, userID uuid.UUID) ([]domain.Device, error) {
	var devices []domain.Device
	query := `
		SELECT id, user_id, device_name, device_type, last_ip_address,
			   last_user_agent, is_trusted, created_at, last_seen_at
		FROM devices
		WHERE user_id = $1
		ORDER BY last_seen_at DESC
	`

	err := r.db.SelectContext(ctx, &devices, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to find devices: %w", err)
	}

	return devices, nil
}

// UpdateLastSeen updates device last seen info
func (r *DeviceRepository) UpdateLastSeen(ctx context.Context, deviceID uuid.UUID, ipAddress, userAgent string) error {
	query := `
		UPDATE devices
		SET last_seen_at = $1, last_ip_address = $2, last_user_agent = $3
		WHERE id = $4
	`

	_, err := r.db.ExecContext(ctx, query, time.Now(), ipAddress, userAgent, deviceID)
	if err != nil {
		return fmt.Errorf("failed to update last seen: %w", err)
	}

	return nil
}

// SetTrusted marks a device as trusted
func (r *DeviceRepository) SetTrusted(ctx context.Context, deviceID uuid.UUID, trusted bool) error {
	query := `
		UPDATE devices
		SET is_trusted = $1
		WHERE id = $2
	`

	_, err := r.db.ExecContext(ctx, query, trusted, deviceID)
	if err != nil {
		return fmt.Errorf("failed to set device trust: %w", err)
	}

	return nil
}

// Delete deletes a device
func (r *DeviceRepository) Delete(ctx context.Context, deviceID uuid.UUID) error {
	query := `DELETE FROM devices WHERE id = $1`

	_, err := r.db.ExecContext(ctx, query, deviceID)
	if err != nil {
		return fmt.Errorf("failed to delete device: %w", err)
	}

	return nil
}
