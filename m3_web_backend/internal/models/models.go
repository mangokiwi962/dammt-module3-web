package models

// Site represents a managed proxy target matching Lâm's Web UI schema.
type Site struct {
	SiteID          string   `json:"site_id"`
	Name            string   `json:"name"`
	TargetURL       string   `json:"target_url"`
	PathPrefix      string   `json:"path_prefix"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	AuthRequired    bool     `json:"auth_required"`
	AssignedScripts []string `json:"assigned_scripts"`
	Status          string   `json:"status"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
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

// ContractBScriptResponse matches the Contract B response agreed with Module 2.
type ContractBScriptResponse struct {
	SiteID        string `json:"site_id"`
	ScriptName    string `json:"script_name"`
	Language      string `json:"language"`
	Version       int    `json:"version"`
	EntryPoint    string `json:"entry_point"`
	ContentBase64 string `json:"content_base64"`
	Status        string `json:"status"`
}

// ContractBConfigSite is one site entry returned to Module 1's config poller.
type ContractBConfigSite struct {
	SiteID          string   `json:"site_id"`
	Name            string   `json:"name"`
	TargetURL       string   `json:"target_url"`
	PathPrefix      string   `json:"path_prefix"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	AuthRequired    bool     `json:"auth_required"`
	ScriptName      string   `json:"script_name"`
	AssignedScripts []string `json:"assigned_scripts"`
	Status          string   `json:"status"`
}

// ContractBConfigResponse is polled by Module 1 every 5 seconds.
type ContractBConfigResponse struct {
	Version   int                   `json:"version"`
	UpdatedAt string                `json:"updated_at"`
	Sites     []ContractBConfigSite `json:"sites"`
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

// RateLimitRule matches Module 5 rate_limits item schema.
type RateLimitRule struct {
	RuleID            string `json:"rule_id,omitempty"`
	Endpoint          string `json:"endpoint"`
	LimitRequests     int    `json:"limit_requests"`
	TimeWindowSeconds int    `json:"time_window_seconds"`
}

// QuotaRule matches Module 5 quotas item schema.
type QuotaRule struct {
	QuotaID        string `json:"quota_id,omitempty"`
	UserID         string `json:"user_id"`
	MaxBandwidthMB int    `json:"max_bandwidth_mb"`
	ResetPeriod    string `json:"reset_period"`
}

// TrafficRulesResponse matches the JSON format requested by Module 5.
type TrafficRulesResponse struct {
	RateLimits []RateLimitRule `json:"rate_limits"`
	Quotas     []QuotaRule     `json:"quotas"`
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
