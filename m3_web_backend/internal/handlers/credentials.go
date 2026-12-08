package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// CredentialHandler manages per-(site_id, user_id) upstream credentials and Module 2 internal lookup.
type CredentialHandler struct {
	DB                   *sql.DB
	Module2CredentialURL string
	InternalAPIKey       string
}

type credentialUpsertInput struct {
	UserID     string `json:"user_id"`
	SiteID     string `json:"site_id"`
	Type       string `json:"type"`
	HeaderName string `json:"header_name"`
	Value      string `json:"value"`
	Status     string `json:"status"`
	ExpiresAt  string `json:"expires_at"`
}

func normalizeCredType(raw string) (string, string, bool) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.ReplaceAll(clean, "-", "_")
	clean = strings.ReplaceAll(clean, " ", "_")
	switch clean {
	case "session", "cookie":
		return "session", "Cookie", true
	case "basic_auth", "basic":
		return "basic_auth", "Authorization", true
	case "api_key", "apikey":
		return "api_key", "X-API-Key", true
	case "bearer", "bearer_token":
		return "bearer", "Authorization", true
	default:
		return "", "", false
	}
}

func (h *CredentialHandler) List(c *gin.Context) {
	rows, err := h.DB.Query(
		`SELECT credential_id, user_id, site_id, type, header_name, value, status, expires_at, created_at, updated_at
		 FROM credentials ORDER BY updated_at DESC`,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query credentials"})
		return
	}
	defer rows.Close()

	list := make([]models.Credential, 0)
	for rows.Next() {
		var item models.Credential
		if err := rows.Scan(&item.CredentialID, &item.UserID, &item.SiteID, &item.Type, &item.HeaderName, &item.Value, &item.Status, &item.ExpiresAt, &item.CreatedAt, &item.UpdatedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan credential"})
			return
		}
		list = append(list, item)
	}
	c.JSON(http.StatusOK, list)
}

func (h *CredentialHandler) Upsert(c *gin.Context) {
	var in credentialUpsertInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	in.UserID = strings.TrimSpace(in.UserID)
	in.SiteID = strings.TrimSpace(in.SiteID)
	in.HeaderName = strings.TrimSpace(in.HeaderName)
	in.Status = strings.TrimSpace(in.Status)
	in.ExpiresAt = strings.TrimSpace(in.ExpiresAt)

	if in.UserID == "" || in.SiteID == "" || strings.TrimSpace(in.Value) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "site_id, user_id, and value are required"})
		return
	}

	credType, defaultHeader, ok := normalizeCredType(in.Type)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid credential type; expected session, basic_auth, api_key, or bearer"})
		return
	}
	if in.HeaderName == "" {
		in.HeaderName = defaultHeader
	}
	if in.Status == "" {
		in.Status = "active"
	}

	var siteCount int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM sites WHERE site_id = ?`, in.SiteID).Scan(&siteCount); err != nil || siteCount == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	credID := "cred_" + uuid.NewString()[:8]

	// Preserve original credential_id and created_at when updating an existing (site_id, user_id) pair.
	var existingID, existingCreated string
	err := h.DB.QueryRow(
		`SELECT credential_id, created_at FROM credentials WHERE site_id = ? AND user_id = ?`,
		in.SiteID, in.UserID,
	).Scan(&existingID, &existingCreated)
	isUpdate := err == nil
	if isUpdate {
		credID = existingID
	} else {
		existingCreated = now
	}

	_, err = h.DB.Exec(
		`INSERT INTO credentials (credential_id, user_id, site_id, type, header_name, value, status, expires_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(site_id, user_id) DO UPDATE SET
			type = excluded.type,
			header_name = excluded.header_name,
			value = excluded.value,
			status = excluded.status,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at`,
		credID, in.UserID, in.SiteID, credType, in.HeaderName, in.Value, in.Status, in.ExpiresAt, existingCreated, now,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save credential"})
		return
	}

	saved := models.Credential{
		CredentialID: credID,
		UserID:       in.UserID,
		SiteID:       in.SiteID,
		Type:         credType,
		HeaderName:   in.HeaderName,
		Value:        in.Value,
		Status:       in.Status,
		ExpiresAt:    in.ExpiresAt,
		CreatedAt:    existingCreated,
		UpdatedAt:    now,
	}

	if h.Module2CredentialURL != "" {
		go h.syncToModule2(saved)
	}

	statusCode := http.StatusCreated
	if isUpdate {
		statusCode = http.StatusOK
	}
	c.JSON(statusCode, saved)
}

func (h *CredentialHandler) GetBySiteAndUser(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	userID := strings.TrimSpace(c.Param("user_id"))

	var item models.Credential
	err := h.DB.QueryRow(
		`SELECT credential_id, user_id, site_id, type, header_name, value, status, expires_at, created_at, updated_at
		 FROM credentials WHERE site_id = ? AND user_id = ? AND status = 'active'`,
		siteID, userID,
	).Scan(&item.CredentialID, &item.UserID, &item.SiteID, &item.Type, &item.HeaderName, &item.Value, &item.Status, &item.ExpiresAt, &item.CreatedAt, &item.UpdatedAt)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "credential not found for site_id and user_id"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query credential"})
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *CredentialHandler) Delete(c *gin.Context) {
	credID := strings.TrimSpace(c.Param("credential_id"))
	res, err := h.DB.Exec(`DELETE FROM credentials WHERE credential_id = ?`, credID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete credential"})
		return
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "credential deleted"})
}

func (h *CredentialHandler) syncToModule2(cred models.Credential) {
	body, err := json.Marshal(cred)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, h.Module2CredentialURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if h.InternalAPIKey != "" {
		req.Header.Set("X-API-Key", h.InternalAPIKey)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
