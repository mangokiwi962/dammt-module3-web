package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TrafficRuleHandler manages rate_limits and quota_limits for Module 5.
type TrafficRuleHandler struct {
	DB *sql.DB
}

type quotaInput struct {
	QuotaID          string `json:"quota_id"`
	UserID           string `json:"user_id"`
	LimitBytes       int64  `json:"limit_bytes"`
	BandwidthLimitMB int64  `json:"bandwidth_limit_mb"`
	MaxBandwidthMB   int64  `json:"max_bandwidth_mb"`
	ResetPeriod      string `json:"reset_period"`
}

type trafficRulesInput struct {
	RateLimits  []models.RateLimitRule `json:"rate_limits"`
	QuotaLimits []quotaInput           `json:"quota_limits"`
	Quotas      []quotaInput           `json:"quotas"`
}

func (h *TrafficRuleHandler) Get(c *gin.Context) {
	resp, err := h.loadRules()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load traffic rules"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *TrafficRuleHandler) Update(c *gin.Context) {
	var in trafficRulesInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}

	normalizedRL := make([]models.RateLimitRule, 0, len(in.RateLimits))
	for _, rl := range in.RateLimits {
		endpoint := strings.TrimSpace(rl.Endpoint)
		if endpoint == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "rate_limit endpoint is required"})
			return
		}
		limits := rl.Limits
		if len(limits) == 0 {
			if rl.LimitRequests <= 0 || (rl.TimeWindowSeconds <= 0 && strings.TrimSpace(rl.Period) == "") {
				c.JSON(http.StatusBadRequest, gin.H{"error": "each rate_limit requires limits[] or limit_requests > 0 with time_window_seconds/period"})
				return
			}
			limits = []models.RateLimitTier{{
				LimitRequests:     rl.LimitRequests,
				Period:            strings.TrimSpace(rl.Period),
				TimeWindowSeconds: rl.TimeWindowSeconds,
			}}
		}
		for _, t := range limits {
			if t.LimitRequests <= 0 || (t.TimeWindowSeconds <= 0 && strings.TrimSpace(t.Period) == "") {
				c.JSON(http.StatusBadRequest, gin.H{"error": "each rate_limit tier requires limit_requests > 0 and period or time_window_seconds > 0"})
				return
			}
		}
		id := rl.RuleID
		if id == "" {
			id = "rl_" + uuid.NewString()[:8]
		}
		normalizedRL = append(normalizedRL, models.RateLimitRule{
			RuleID:            id,
			Endpoint:          endpoint,
			Limits:            limits,
			LimitRequests:     limits[0].LimitRequests,
			TimeWindowSeconds: limits[0].TimeWindowSeconds,
		})
	}

	rawQuotas := in.QuotaLimits
	if len(rawQuotas) == 0 {
		rawQuotas = in.Quotas
	}
	normalizedQuotas := make([]models.QuotaLimitRule, 0, len(rawQuotas))
	for _, q := range rawQuotas {
		uid := strings.TrimSpace(q.UserID)
		mb := q.BandwidthLimitMB
		if mb <= 0 {
			mb = q.MaxBandwidthMB
		}
		if mb <= 0 && q.LimitBytes > 0 {
			mb = q.LimitBytes / (1024 * 1024)
			if mb <= 0 {
				mb = 1
			}
		}
		period := strings.TrimSpace(q.ResetPeriod)
		if uid == "" || mb <= 0 || period == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "each quota requires user_id, bandwidth_limit_mb (or limit_bytes) > 0, and reset_period"})
			return
		}
		id := q.QuotaID
		if id == "" {
			id = "q_" + uuid.NewString()[:8]
		}
		normalizedQuotas = append(normalizedQuotas, models.QuotaLimitRule{
			QuotaID:          id,
			UserID:           uid,
			MaxBandwidthMB:   mb,
			BandwidthLimitMB: mb,
			LimitBytes:       mb * 1024 * 1024,
			ResetPeriod:      period,
		})
	}

	tx, err := h.DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to begin transaction"})
		return
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM rate_limit_rules`); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update rate limits"})
		return
	}
	for _, rl := range normalizedRL {
		limitsJSON, _ := json.Marshal(rl.Limits)
		winSec := int(rl.TimeWindowSeconds)
		if winSec <= 0 {
			winSec = 1
		}
		if _, err := tx.Exec(
			`INSERT INTO rate_limit_rules (rule_id, endpoint, limit_requests, time_window_seconds, limits_json) VALUES (?, ?, ?, ?, ?)`,
			rl.RuleID, rl.Endpoint, rl.LimitRequests, winSec, string(limitsJSON),
		); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to insert rate limit rule"})
			return
		}
	}

	if _, err := tx.Exec(`DELETE FROM quota_rules`); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update quotas"})
		return
	}
	for _, q := range normalizedQuotas {
		if _, err := tx.Exec(
			`INSERT INTO quota_rules (quota_id, user_id, max_bandwidth_mb, reset_period) VALUES (?, ?, ?, ?)`,
			q.QuotaID, q.UserID, q.MaxBandwidthMB, q.ResetPeriod,
		); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to insert quota rule"})
			return
		}
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to commit traffic rules"})
		return
	}

	resp, err := h.loadRules()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to reload traffic rules"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *TrafficRuleHandler) loadRules() (models.TrafficRulesResponse, error) {
	rateLimits := make([]models.RateLimitRule, 0)
	rows, err := h.DB.Query(`SELECT endpoint, limit_requests, time_window_seconds, limits_json FROM rate_limit_rules ORDER BY endpoint ASC`)
	if err != nil {
		return models.TrafficRulesResponse{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var endpoint, limitsRaw string
		var limitReq, winSec int
		if err := rows.Scan(&endpoint, &limitReq, &winSec, &limitsRaw); err != nil {
			return models.TrafficRulesResponse{}, err
		}
		var tiers []models.RateLimitTier
		if err := json.Unmarshal([]byte(limitsRaw), &tiers); err != nil || len(tiers) == 0 {
			tiers = []models.RateLimitTier{{
				LimitRequests:     limitReq,
				TimeWindowSeconds: float64(winSec),
			}}
		}
		rateLimits = append(rateLimits, models.RateLimitRule{
			Endpoint: endpoint,
			Limits:   tiers,
		})
	}

	quotaLimits := make([]models.QuotaLimitRule, 0)
	qRows, err := h.DB.Query(`SELECT user_id, max_bandwidth_mb, reset_period FROM quota_rules ORDER BY user_id ASC`)
	if err != nil {
		return models.TrafficRulesResponse{}, err
	}
	defer qRows.Close()
	for qRows.Next() {
		var uid, period string
		var mb int64
		if err := qRows.Scan(&uid, &mb, &period); err != nil {
			return models.TrafficRulesResponse{}, err
		}
		quotaLimits = append(quotaLimits, models.QuotaLimitRule{
			UserID:           uid,
			LimitBytes:       mb * 1024 * 1024,
			BandwidthLimitMB: mb,
			ResetPeriod:      period,
		})
	}

	return models.TrafficRulesResponse{
		RateLimits:  rateLimits,
		QuotaLimits: quotaLimits,
	}, nil
}
