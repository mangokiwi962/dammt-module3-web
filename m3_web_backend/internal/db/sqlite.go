package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

// Open initializes the SQLite database file, configures pragmas, and creates or upgrades tables.
func Open(dbPath string) (*sql.DB, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	conn.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := conn.Exec(p); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	if err := migrate(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func migrate(conn *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS app_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
	role_id TEXT PRIMARY KEY,
	role_name TEXT NOT NULL UNIQUE,
	permissions TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
	user_id TEXT PRIMARY KEY,
	role_id TEXT NOT NULL,
	username TEXT NOT NULL UNIQUE,
	email TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	auth_provider TEXT NOT NULL DEFAULT 'local',
	status TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	FOREIGN KEY (role_id) REFERENCES roles(role_id)
);

CREATE TABLE IF NOT EXISTS sites (
	site_id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	target_url TEXT NOT NULL,
	path_prefix TEXT NOT NULL DEFAULT '',
	strip_path_prefix INTEGER NOT NULL DEFAULT 1,
	host TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	auth_required INTEGER NOT NULL DEFAULT 0,
	assigned_scripts TEXT NOT NULL DEFAULT '[]',
	asset_proxy_enabled INTEGER NOT NULL DEFAULT 1,
	flaresolverr_enabled INTEGER NOT NULL DEFAULT 0,
	flaresolverr_max_timeout_ms INTEGER NOT NULL DEFAULT 0,
	contract_a_timeout_ms INTEGER NOT NULL DEFAULT 0,
	max_intercept_body_bytes INTEGER NOT NULL DEFAULT 0,
	credential_injection INTEGER NOT NULL DEFAULT 0,
	cred_type TEXT NOT NULL DEFAULT '[]',
	cache_ttl_seconds INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_versions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	site_id TEXT NOT NULL,
	version INTEGER NOT NULL,
	snapshot_json TEXT NOT NULL,
	changed_fields TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL,
	UNIQUE (site_id, version)
);

CREATE TABLE IF NOT EXISTS scripts (
	script_id TEXT PRIMARY KEY,
	site_id TEXT NOT NULL,
	script_name TEXT NOT NULL,
	language TEXT NOT NULL,
	version INTEGER NOT NULL,
	file_path TEXT NOT NULL,
	entry_point TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE (site_id, script_name, version),
	FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS site_permissions (
	permission_id TEXT PRIMARY KEY,
	role_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	can_access INTEGER NOT NULL DEFAULT 1,
	UNIQUE (role_id, site_id),
	FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS credentials (
	credential_id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	type TEXT NOT NULL,
	header_name TEXT NOT NULL DEFAULT '',
	value TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'active',
	expires_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE (site_id, user_id),
	FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS traffic_events (
	event_id TEXT PRIMARY KEY,
	site_id TEXT NOT NULL,
	script_name TEXT NOT NULL DEFAULT '',
	request_json TEXT NOT NULL,
	original_response_json TEXT NOT NULL DEFAULT '',
	modified_response_json TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'success',
	timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensitive_routes (
	route_id TEXT PRIMARY KEY,
	site_id TEXT NOT NULL,
	path TEXT NOT NULL,
	match_type TEXT NOT NULL DEFAULT 'prefix',
	methods_json TEXT NOT NULL DEFAULT '["POST"]',
	category TEXT NOT NULL DEFAULT 'auth'
);

CREATE TABLE IF NOT EXISTS rate_limit_rules (
	rule_id TEXT PRIMARY KEY,
	endpoint TEXT NOT NULL UNIQUE,
	limit_requests INTEGER NOT NULL,
	time_window_seconds INTEGER NOT NULL,
	limits_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS quota_rules (
	quota_id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL UNIQUE,
	max_bandwidth_mb INTEGER NOT NULL,
	reset_period TEXT NOT NULL
);
`
	if _, err := conn.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}

	// Safely add columns when upgrading an existing SQLite database created before integration updates.
	siteCols := map[string]string{
		"strip_path_prefix":           "INTEGER NOT NULL DEFAULT 1",
		"asset_proxy_enabled":         "INTEGER NOT NULL DEFAULT 1",
		"flaresolverr_enabled":        "INTEGER NOT NULL DEFAULT 0",
		"flaresolverr_max_timeout_ms": "INTEGER NOT NULL DEFAULT 0",
		"contract_a_timeout_ms":       "INTEGER NOT NULL DEFAULT 0",
		"max_intercept_body_bytes":    "INTEGER NOT NULL DEFAULT 0",
		"credential_injection":        "INTEGER NOT NULL DEFAULT 0",
		"cred_type":                   "TEXT NOT NULL DEFAULT '[]'",
		"cache_ttl_seconds":           "INTEGER NOT NULL DEFAULT 0",
	}
	for col, def := range siteCols {
		if err := ensureColumn(conn, "sites", col, def); err != nil {
			return err
		}
	}
	if err := ensureColumn(conn, "rate_limit_rules", "limits_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}

	return nil
}

func ensureColumn(conn *sql.DB, table, column, definition string) error {
	rows, err := conn.Query(fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return fmt.Errorf("pragma table_info %s: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && name == column {
			return nil
		}
	}
	if _, err := conn.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", table, column, definition)); err != nil {
		return fmt.Errorf("alter %s add %s: %w", table, column, err)
	}
	return nil
}

// BumpVersion increments an integer metadata counter and returns the new value and timestamp.
func BumpVersion(conn *sql.DB, key string) (int, string, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	current, _, _ := GetVersion(conn, key)
	next := current + 1
	_, err := conn.Exec(
		`INSERT INTO app_meta (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, strconv.Itoa(next), now,
	)
	if err != nil {
		return 0, "", err
	}
	return next, now, nil
}

// GetVersion returns the current integer metadata counter and its last update timestamp.
func GetVersion(conn *sql.DB, key string) (int, string, error) {
	var raw string
	var updatedAt string
	err := conn.QueryRow(`SELECT value, updated_at FROM app_meta WHERE key = ?`, key).Scan(&raw, &updatedAt)
	if err == sql.ErrNoRows {
		return 1, time.Now().UTC().Format(time.RFC3339), nil
	}
	if err != nil {
		return 1, "", err
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 1, updatedAt, nil
	}
	return v, updatedAt, nil
}
