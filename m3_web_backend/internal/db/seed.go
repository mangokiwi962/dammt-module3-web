package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Seed populates initial demo roles, users, permissions, and default rules if the DB is brand new.
func Seed(conn *sql.DB) error {
	var initialized string
	err := conn.QueryRow(`SELECT value FROM app_meta WHERE key = 'seeded_v1'`).Scan(&initialized)
	if err == nil && initialized == "1" {
		return nil
	}

	now := time.Now().UTC().Format(time.RFC3339)

	roles := []struct {
		id    string
		name  string
		perms []string
	}{
		{
			id:    "role_user",
			name:  "user",
			perms: []string{"site:read", "traffic:read"},
		},
		{
			id:    "role_admin",
			name:  "admin",
			perms: []string{"site:read", "site:write", "script:read", "script:write", "traffic:read", "user:read", "user:write"},
		},
	}

	for _, r := range roles {
		permJSON, _ := json.Marshal(r.perms)
		if _, err := conn.Exec(
			`INSERT OR IGNORE INTO roles (role_id, role_name, permissions) VALUES (?, ?, ?)`,
			r.id, r.name, string(permJSON),
		); err != nil {
			return fmt.Errorf("seed role %s: %w", r.id, err)
		}
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte("123456"), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash default password: %w", err)
	}
	hash := string(hashBytes)

	users := []struct {
		id       string
		roleID   string
		username string
		email    string
	}{
		{id: "user_001", roleID: "role_user", username: "minh", email: "minh@proxy.local"},
		{id: "user_002", roleID: "role_admin", username: "admin", email: "admin@proxy.local"},
	}

	for _, u := range users {
		if _, err := conn.Exec(
			`INSERT OR IGNORE INTO users (user_id, role_id, username, email, password_hash, auth_provider, status, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, 'local', 'active', ?, ?)`,
			u.id, u.roleID, u.username, u.email, hash, now, now,
		); err != nil {
			return fmt.Errorf("seed user %s: %w", u.username, err)
		}
	}

	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO sites (site_id, name, target_url, path_prefix, strip_path_prefix, host, port, auth_required, assigned_scripts, asset_proxy_enabled, status, created_at, updated_at)
		 VALUES ('site_google', 'Google Search Proxy', 'https://www.google.com', '/google', 1, 'google.proxy.local', 8080, 1, '[]', 1, 'active', ?, ?)`,
		now, now,
	); err != nil {
		return fmt.Errorf("seed site_google: %w", err)
	}

	snapshotJSON := `{"site_id":"site_google","name":"Google Search Proxy","target_url":"https://www.google.com","path_prefix":"/google","strip_path_prefix":true,"host":"google.proxy.local","port":8080,"auth_required":true,"assigned_scripts":[],"asset_proxy_enabled":true,"status":"active","created_at":"` + now + `","updated_at":"` + now + `"}`
	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO site_versions (site_id, version, snapshot_json, changed_fields, created_at)
		 VALUES ('site_google', 1, ?, '["initial"]', ?)`,
		snapshotJSON, now,
	); err != nil {
		return fmt.Errorf("seed site_version: %w", err)
	}

	perms := []struct {
		id        string
		roleID    string
		siteID    string
		canAccess int
	}{
		{"perm_001", "role_user", "site_google", 1},
		{"perm_002", "role_user", "site_youtube", 0},
		{"perm_003", "role_admin", "site_google", 1},
		{"perm_004", "role_admin", "site_youtube", 1},
	}
	for _, p := range perms {
		if _, err := conn.Exec(
			`INSERT OR IGNORE INTO site_permissions (permission_id, role_id, site_id, can_access) VALUES (?, ?, ?, ?)`,
			p.id, p.roleID, p.siteID, p.canAccess,
		); err != nil {
			return fmt.Errorf("seed site_permission %s: %w", p.id, err)
		}
	}

	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO sensitive_routes (route_id, site_id, path, match_type, methods_json, category)
		 VALUES ('sr_001', 'site_google', '/login', 'prefix', '["POST"]', 'auth')`,
	); err != nil {
		return fmt.Errorf("seed sensitive route: %w", err)
	}

	// Default rate limits matching Module 5's config/rules.json and Row 14.
	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO rate_limit_rules (rule_id, endpoint, limit_requests, time_window_seconds, limits_json) VALUES
		 ('rl_001', '/api', 10, 1, '[{"limit_requests":10,"period":"second"},{"limit_requests":50,"period":"minute"}]'),
		 ('rl_002', '/static', 100, 1, '[{"limit_requests":100,"time_window_seconds":1}]')`,
	); err != nil {
		return fmt.Errorf("seed rate limits: %w", err)
	}
	if _, err := conn.Exec(
		`INSERT OR IGNORE INTO quota_rules (quota_id, user_id, max_bandwidth_mb, reset_period) VALUES
		 ('q_001', 'vip_user_1', 1024, 'monthly'),
		 ('q_002', 'normal_user', 50, 'daily'),
		 ('q_003', 'user_001', 50, 'daily')`,
	); err != nil {
		return fmt.Errorf("seed quotas: %w", err)
	}

	_, _ = conn.Exec(`INSERT OR IGNORE INTO app_meta (key, value, updated_at) VALUES ('config_version', '1', ?)`, now)
	_, _ = conn.Exec(`INSERT OR IGNORE INTO app_meta (key, value, updated_at) VALUES ('sensitive_routes_version', '1', ?)`, now)
	_, _ = conn.Exec(`INSERT OR REPLACE INTO app_meta (key, value, updated_at) VALUES ('seeded_v1', '1', ?)`, now)
	return nil
}
