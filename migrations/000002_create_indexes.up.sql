-- Composite index for active sessions lookup
CREATE INDEX idx_sessions_user_active ON sessions(user_id, is_active) 
WHERE is_active = TRUE;

-- Index for token expiry cleanup
CREATE INDEX idx_sessions_refresh_expiry ON sessions(refresh_token_expiry) 
WHERE is_active = TRUE;

-- Index for audit log queries
CREATE INDEX idx_audit_logs_user_event ON audit_logs(user_id, event_type, created_at DESC);

-- Index for device lookup by user
CREATE INDEX idx_devices_user_last_seen ON devices(user_id, last_seen_at DESC);

-- Partial index for locked accounts
CREATE INDEX idx_users_locked ON users(id) WHERE is_locked = TRUE;
