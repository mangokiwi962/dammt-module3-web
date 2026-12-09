package models

// Site represents a managed proxy target supporting both Web UI and Module 1 fields.
type Site struct {
	SiteID                 string   `json:"site_id"`
	Name                   string   `json:"name"`
	TargetURL              string   `json:"target_url"`
	PathPrefix             string   `json:"path_prefix"`
	StripPathPrefix        bool     `json:"strip_path_prefix"`
	Host                   string   `json:"host"`
	Port                   int      `json:"port"`
	AuthRequired           bool     `json:"auth_required"`
	AssignedScripts        []string `json:"assigned_scripts"`
	AssetProxyEnabled      bool     `json:"asset_proxy_enabled"`
	FlareSolverrEnabled    bool     `json:"flaresolverr_enabled"`
	FlareSolverrMaxTimeout int      `json:"flaresolverr_max_timeout_ms,omitempty"`
	ContractATimeoutMs     int      `json:"contract_a_timeout_ms,omitempty"`
	MaxInterceptBodyBytes  int64    `json:"max_intercept_body_bytes,omitempty"`
	CredentialInjection    bool     `json:"credential_injection"`
	CredType               []string `json:"cred_type"`
	CacheTTLSeconds        int      `json:"cache_ttl_seconds,omitempty"`
	Status                 string   `json:"status"`
	CreatedAt              string   `json:"created_at"`
	UpdatedAt              string   `json:"updated_at"`
}

// SiteVersion tracks configuration history for rollback support.
type SiteVersion struct {
	Version       int      `json:"version"`
	SiteID        string   `json:"site_id"`
	Snapshot      Site     `json:"snapshot"`
	ChangedFields []string `json:"changed_fields"`
	CreatedAt     string   `json:"created_at"`
}

// ScriptVersion represents one versioned script file belonging to a site.
type ScriptVersion struct {
	ScriptID   string `json:"script_id"`
	SiteID     string `json:"site_id"`
	ScriptName string `json:"script_name"`
	Language   string `json:"language"`
	Version    int    `json:"version"`
	EntryPoint string `json:"entry_point"`
	FilePath   string `json:"-"`
	Content    string `json:"content,omitempty"`
	Status     string `json:"status"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// ContractBScriptResponse satisfies both Module 1 (plain content) and Module 2 (base64 + metadata).
type ContractBScriptResponse struct {
	SiteID        string `json:"site_id"`
	ScriptName    string `json:"script_name"`
	Language      string `json:"language"`
	Version       int    `json:"version"`
	EntryPoint    string `json:"entry_point"`
	Content       string `json:"content"`
	ContentBase64 string `json:"content_base64"`
	Status        string `json:"status"`
}

// InternalSiteConfig matches Module 1's Site struct (site.go) and Row 7 of Yêu cầu tích hợp.
type InternalSiteConfig struct {
	SiteID                 string   `json:"site_id"`
	Name                   string   `json:"name"`
	Enabled                bool     `json:"enabled"`
	Status                 string   `json:"status"`
	TargetURL              string   `json:"target_url"`
	Upstream               string   `json:"upstream"`
	PathPrefix             string   `json:"path_prefix"`
	StripPathPrefix        bool     `json:"strip_path_prefix"`
	Host                   string   `json:"host,omitempty"`
	Hosts                  []string `json:"hosts"`
	Port                   int      `json:"port,omitempty"`
	Ports                  []int    `json:"ports"`
	ScriptName             string   `json:"script_name"`
	AssignedScripts        []string `json:"assigned_scripts"`
	Intercept              bool     `json:"intercept"`
	AuthRequired           bool     `json:"auth_required"`
	AssetProxyEnabled      bool     `json:"asset_proxy_enabled"`
	FlareSolverrEnabled    bool     `json:"flaresolverr_enabled"`
	FlareSolverrMaxTimeout int      `json:"flaresolverr_max_timeout_ms,omitempty"`
	ContractATimeoutMs     int      `json:"contract_a_timeout_ms,omitempty"`
	MaxInterceptBodyBytes  int64    `json:"max_intercept_body_bytes,omitempty"`
	CredentialInjection    bool     `json:"credential_injection"`
	CredType               []string `json:"cred_type,omitempty"`
	CacheTTLSeconds        int      `json:"cache_ttl_seconds,omitempty"`
}

// InternalSitesResponse matches Module 1's SitesDocument ({ version string, sites []Site }).
type InternalSitesResponse struct {
	Version   string               `json:"version"`
	UpdatedAt string               `json:"updated_at"`
	Sites     []InternalSiteConfig `json:"sites"`
}

// Credential stores per-(site_id, user_id) upstream credentials for Module 2 injection.
type Credential struct {
	CredentialID string `json:"credential_id"`
	UserID       string `json:"user_id"`
	SiteID       string `json:"site_id"`
	Type         string `json:"type"`
	HeaderName   string `json:"header_name"`
	Value        string `json:"value"`
	Status       string `json:"status"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// Module2CredentialPayload matches Module 2's POST /credentials/register JSON (Row 4).
type Module2CredentialPayload struct {
	UserID        string `json:"user_id"`
	SiteID        string `json:"site_id"`
	CredType      string `json:"cred_type"`
	APIKey        string `json:"api_key,omitempty"`
	APIKeyHeader  string `json:"api_key_header,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	BearerToken   string `json:"bearer_token,omitempty"`
	SessionCookie string `json:"session_cookie,omitempty"`
}

// TrafficRequest mirrors the request object inside Lâm's TRAFFIC_EVENT schema.
type TrafficRequest struct {
	URL        string            `json:"url"`
	Method     string            `json:"method"`
	Headers    map[string]string `json:"headers"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

// TrafficResponse mirrors original_response / modified_response inside TRAFFIC_EVENT.
type TrafficResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

// TrafficEvent matches Lâm's TRAFFIC_EVENT schema.
type TrafficEvent struct {
	EventID          string           `json:"event_id"`
	SiteID           string           `json:"site_id"`
	ScriptName       string           `json:"script_name"`
	Request          TrafficRequest   `json:"request"`
	OriginalResponse *TrafficResponse `json:"original_response,omitempty"`
	ModifiedResponse *TrafficResponse `json:"modified_response,omitempty"`
	Status           string           `json:"status"`
	Timestamp        string           `json:"timestamp"`
}

// SensitiveRoute represents a sensitive path entry for Module 4.
type SensitiveRoute struct {
	RouteID  string   `json:"route_id"`
	SiteID   string   `json:"site_id"`
	Path     string   `json:"path"`
	Match    string   `json:"match"`
	Methods  []string `json:"methods"`
	Category string   `json:"category"`
}

// SensitiveRoutesResponse matches GET /contract-b/sensitive-routes agreed with Module 4.
type SensitiveRoutesResponse struct {
	Version   int              `json:"version"`
	UpdatedAt string           `json:"updated_at"`
	Routes    []SensitiveRoute `json:"routes"`
}

// RateLimitTier defines one rate limit window in Module 5's multi-tier limits array.
type RateLimitTier struct {
	LimitRequests     int     `json:"limit_requests"`
	Period            string  `json:"period,omitempty"`
	TimeWindowSeconds float64 `json:"time_window_seconds,omitempty"`
}

// RateLimitRule matches Module 5 rate_limits item schema (supporting both limits[] and flat fields).
type RateLimitRule struct {
	RuleID            string          `json:"rule_id,omitempty"`
	Endpoint          string          `json:"endpoint"`
	Limits            []RateLimitTier `json:"limits,omitempty"`
	LimitRequests     int             `json:"limit_requests,omitempty"`
	TimeWindowSeconds float64         `json:"time_window_seconds,omitempty"`
	Period            string          `json:"period,omitempty"`
}

// QuotaLimitRule matches Module 5's quota_limits item (both limit_bytes for M5 plugin and bandwidth_limit_mb for Row 14).
type QuotaLimitRule struct {
	QuotaID          string `json:"quota_id,omitempty"`
	UserID           string `json:"user_id"`
	LimitBytes       int64  `json:"limit_bytes"`
	BandwidthLimitMB int64  `json:"bandwidth_limit_mb,omitempty"`
	MaxBandwidthMB   int64  `json:"-"`
	ResetPeriod      string `json:"reset_period"`
}

// TrafficRulesResponse matches Module 5's actual Go plugin parser and Row 14.
type TrafficRulesResponse struct {
	RateLimits  []RateLimitRule  `json:"rate_limits"`
	QuotaLimits []QuotaLimitRule `json:"quota_limits"`
}

// UserView matches Minh's compact API User schema.
type UserView struct {
	UserID       string   `json:"user_id"`
	Username     string   `json:"username"`
	Email        string   `json:"email"`
	Role         string   `json:"role"`
	AuthProvider string   `json:"auth_provider"`
	AllowedSites []string `json:"allowed_sites"`
	Status       string   `json:"status"`
	CreatedAt    string   `json:"created_at"`
	UpdatedAt    string   `json:"updated_at"`
}
