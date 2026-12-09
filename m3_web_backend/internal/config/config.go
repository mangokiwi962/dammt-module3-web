package config

import (
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// AppConfig holds runtime configuration loaded from YAML and environment variables.
type AppConfig struct {
	Port                  string
	CookieName            string
	LoginURL              string
	JWTSecret             string
	JWTTTLSeconds         int
	InternalAPIKey        string
	RequireInternalAPIKey bool
	DBPath                string
	ScriptsDir            string
	LogFile               string
	AllowedOrigins        []string
	Module2CredentialURL  string
	Module2APIKey         string
	SeedDemoData          bool
}

type yamlConfig struct {
	Server struct {
		Port          int    `yaml:"port"`
		CookieName    string `yaml:"cookie_name"`
		LoginURL      string `yaml:"login_url"`
		JWTTTLSeconds int    `yaml:"jwt_ttl_seconds"`
	} `yaml:"server"`
	Storage struct {
		DBPath     string `yaml:"db_path"`
		ScriptsDir string `yaml:"scripts_dir"`
		LogFile    string `yaml:"log_file"`
	} `yaml:"storage"`
	Cors struct {
		AllowedOrigins []string `yaml:"allowed_origins"`
	} `yaml:"cors"`
	Defaults struct {
		SeedDemoData bool `yaml:"seed_demo_data"`
	} `yaml:"defaults"`
}

// Load reads defaults from YAML (if present) and applies environment overrides.
func Load(yamlPath string) AppConfig {
	cfg := AppConfig{
		Port:           "8301",
		CookieName:     "access_token",
		LoginURL:       "/login",
		JWTTTLSeconds:  3600,
		DBPath:         "./data/m3.db",
		ScriptsDir:     "./data/scripts",
		LogFile:        "./logs/backend.log",
		AllowedOrigins: []string{"http://localhost:8300", "http://localhost:5173"},
		SeedDemoData:   true,
	}

	if yamlPath != "" {
		if raw, err := os.ReadFile(yamlPath); err == nil {
			var parsed yamlConfig
			if err := yaml.Unmarshal(raw, &parsed); err == nil {
				if parsed.Server.Port > 0 {
					cfg.Port = strconv.Itoa(parsed.Server.Port)
				}
				if parsed.Server.CookieName != "" {
					cfg.CookieName = parsed.Server.CookieName
				}
				if parsed.Server.LoginURL != "" {
					cfg.LoginURL = parsed.Server.LoginURL
				}
				if parsed.Server.JWTTTLSeconds > 0 {
					cfg.JWTTTLSeconds = parsed.Server.JWTTTLSeconds
				}
				if parsed.Storage.DBPath != "" {
					cfg.DBPath = parsed.Storage.DBPath
				}
				if parsed.Storage.ScriptsDir != "" {
					cfg.ScriptsDir = parsed.Storage.ScriptsDir
				}
				if parsed.Storage.LogFile != "" {
					cfg.LogFile = parsed.Storage.LogFile
				}
				if len(parsed.Cors.AllowedOrigins) > 0 {
					cfg.AllowedOrigins = parsed.Cors.AllowedOrigins
				}
				cfg.SeedDemoData = parsed.Defaults.SeedDemoData
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv("PORT")); v != "" {
		cfg.Port = v
	}
	if v := strings.TrimSpace(os.Getenv("COOKIE_NAME")); v != "" {
		cfg.CookieName = v
	}
	if v := strings.TrimSpace(os.Getenv("LOGIN_URL")); v != "" {
		cfg.LoginURL = v
	}
	if v := strings.TrimSpace(os.Getenv("JWT_SECRET")); v != "" {
		cfg.JWTSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("INTERNAL_API_KEY")); v != "" {
		cfg.InternalAPIKey = v
	}
	if v := strings.TrimSpace(os.Getenv("REQUIRE_INTERNAL_API_KEY")); v != "" {
		cfg.RequireInternalAPIKey = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("DB_PATH")); v != "" {
		cfg.DBPath = v
	}
	if v := strings.TrimSpace(os.Getenv("SCRIPTS_DIR")); v != "" {
		cfg.ScriptsDir = v
	}
	if v := strings.TrimSpace(os.Getenv("LOG_FILE")); v != "" {
		cfg.LogFile = v
	}
	if v := strings.TrimSpace(os.Getenv("MODULE2_CREDENTIAL_URL")); v != "" {
		cfg.Module2CredentialURL = v
	}
	if v := strings.TrimSpace(os.Getenv("MODULE2_API_KEY")); v != "" {
		cfg.Module2APIKey = v
	}
	if v := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS")); v != "" {
		parts := strings.Split(v, ",")
		origins := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				origins = append(origins, trimmed)
			}
		}
		if len(origins) > 0 {
			cfg.AllowedOrigins = origins
		}
	}
	if v := strings.TrimSpace(os.Getenv("SEED_DEMO_DATA")); v != "" {
		cfg.SeedDemoData = strings.EqualFold(v, "true") || v == "1"
	}

	return cfg
}
