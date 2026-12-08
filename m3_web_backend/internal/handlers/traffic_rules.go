package handlers

import (
	"database/sql"
	"net/http"
	"strings"

	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TrafficRuleHandler manages rate_limits and quotas for Module 5.
type TrafficRuleHandler struct {
	DB *sql.DB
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
	var in models.TrafficRulesResponse
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}

	for _, rl := range in.RateLimits {
		if strings.TrimSpace(rl.Endpoint) == "" || rl.LimitRequests <= 0 || rl.TimeWindowSeconds <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "each rate_limit requires endpoint, limit_requests > 0, and time_window_seconds > 0"})
			return
		}
	}
	for _, q := range in.Quotas {
		if strings.TrimSpace(q.UserID) == "" || q.MaxBandwidthMB <= 0 || strings.TrimSpace(q.ResetPeriod) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "each quota requires user_id, max_bandwidth_mb > 0, and reset_period"})
			return
		}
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
	for _, rl := range in.RateLimits {
		id := rl.RuleID
		if id == "" {
			id = "rl_" + uuid.NewString()[:8]
		}
		if _, err := tx.Exec(
			`INSERT INTO rate_limit_rules (rule_id, endpoint, limit_requests, time_window_seconds) VALUES (?, ?, ?, ?)`,
			id, strings.TrimSpace(rl.Endpoint), rl.LimitRequests, rl.TimeWindowSeconds,
		); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to insert rate limit rule"})
			return
		}
	}

	if _, err := tx.Exec(`DELETE FROM quota_rules`); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update quotas"})
		return
	}
	for _, q := range in.Quotas {
		id := q.QuotaID
		if id == "" {
			id = "q_" + uuid.NewString()[:8]
		}
		if _, err := tx.Exec(
			`INSERT INTO quota_rules (quota_id, user_id, max_bandwidth_mb, reset_period) VALUES (?, ?, ?, ?)`,
			id, strings.TrimSpace(q.UserID), q.MaxBandwidthMB, strings.TrimSpace(q.ResetPeriod),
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
	rows, err := h.DB.Query(`SELECT endpoint, limit_requests, time_window_seconds FROM rate_limit_rules ORDER BY endpoint ASC`)
	if err != nil {
		return models.TrafficRulesResponse{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var item models.RateLimitRule
		if err := rows.Scan(&item.Endpoint, &item.LimitRequests, &item.TimeWindowSeconds); err != nil {
			return models.TrafficRulesResponse{}, err
		}
		rateLimits = append(rateLimits, item)
	}

	quotas := make([]models.QuotaRule, 0)
	qRows, err := h.DB.Query(`SELECT user_id, max_bandwidth_mb, reset_period FROM quota_rules ORDER BY user_id ASC`)
	if err != nil {
		return models.TrafficRulesResponse{}, err
	}
	defer qRows.Close()
	for qRows.Next() {
		var item models.QuotaRule
		if err := qRows.Scan(&item.UserID, &item.MaxBandwidthMB, &item.ResetPeriod); err != nil {
			return models.TrafficRulesResponse{}, err
		}
		quotas = append(quotas, item)
	}

	return models.TrafficRulesResponse{
		RateLimits: rateLimits,
		Quotas:     quotas,
	}, nil
}
