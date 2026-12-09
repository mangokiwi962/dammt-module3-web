package handlers

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// CredentialHandler manages per-(site_id, user_id) upstream credentials and Module 2 sync/lookup.
type CredentialHandler struct {
	DB                   *sql.DB
	Module2CredentialURL string
	Module2APIKey        string
}

type credentialUpsertInput struct {
	UserID        string `json:"user_id"`
	SiteID        string `json:"site_id"`
	Type          string `json:"type"`
	CredType      string `json:"cred_type"`
	HeaderName    string `json:"header_name"`
	Value         string `json:"value"`
	APIKey        string `json:"api_key"`
	APIKeyHeader  string `json:"api_key_header"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	BearerToken   string `json:"bearer_token"`
	SessionCookie string `json:"session_cookie"`
	Status        string `json:"status"`
	ExpiresAt     string `json:"expires_at"`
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

func resolveCredentialInput(in *credentialUpsertInput) (string, string, string, string) {
	rawType := in.Type
	if rawType == "" {
		rawType = in.CredType
	}
	credType, defaultHeader, ok := normalizeCredType(rawType)
	if !ok {
		return "", "", "", "invalid credential type; expected session, basic_auth, api_key, or bearer"
	}

	headerName := strings.TrimSpace(in.HeaderName)
	if headerName == "" && strings.TrimSpace(in.APIKeyHeader) != "" {
		headerName = strings.TrimSpace(in.APIKeyHeader)
	}
	if headerName == "" {
		headerName = defaultHeader
	}

	val := strings.TrimSpace(in.Value)
	if val == "" {
		switch credType {
		case "api_key":
			val = strings.TrimSpace(in.APIKey)
		case "basic_auth":
			if in.Username != "" {
				val = in.Username + ":" + in.Password
			}
		case "bearer":
			val = strings.TrimSpace(in.BearerToken)
		case "session":
			val = strings.TrimSpace(in.SessionCookie)
		}
	}
	if val == "" {
		return "", "", "", "site_id, user_id, and credential value are required"
	}
	return credType, headerName, val, ""
}

func toModule2Payload(cred models.Credential) models.Module2CredentialPayload {
	out := models.Module2CredentialPayload{
		UserID:   cred.UserID,
		SiteID:   cred.SiteID,
		CredType: cred.Type,
	}
	switch cred.Type {
	case "api_key":
		out.APIKey = cred.Value
		out.APIKeyHeader = cred.HeaderName
		if out.APIKeyHeader == "" {
			out.APIKeyHeader = "X-API-Key"
		}
	case "bearer":
		token := strings.TrimSpace(cred.Value)
		token = strings.TrimPrefix(token, "Bearer ")
		out.BearerToken = token
	case "session":
		out.SessionCookie = cred.Value
	case "basic_auth":
		raw := strings.TrimSpace(cred.Value)
		if strings.HasPrefix(raw, "Basic ") {
			if decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, "Basic ")); err == nil {
				raw = string(decoded)
			}
		}
		if user, pass, found := strings.Cut(raw, ":"); found {
			out.Username = user
			out.Password = pass
		} else {
			out.Username = raw
		}
	}
	return out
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

// ListInternal returns credentials formatted for Module 2 (supports optional ?site_id=&user_id= filters).
func (h *CredentialHandler) ListInternal(c *gin.Context) {
	siteID := strings.TrimSpace(c.Query("site_id"))
	userID := strings.TrimSpace(c.Query("user_id"))

	query := `SELECT credential_id, user_id, site_id, type, header_name, value, status, expires_at, created_at, updated_at
		 FROM credentials WHERE status = 'active'`
	args := make([]interface{}, 0, 2)
	if siteID != "" {
		query += ` AND site_id = ?`
		args = append(args, siteID)
	}
	if userID != "" {
		query += ` AND user_id = ?`
		args = append(args, userID)
	}
	query += ` ORDER BY updated_at DESC`

	rows, err := h.DB.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query credentials"})
		return
	}
	defer rows.Close()

	payloads := make([]models.Module2CredentialPayload, 0)
	for rows.Next() {
		var item models.Credential
		if err := rows.Scan(&item.CredentialID, &item.UserID, &item.SiteID, &item.Type, &item.HeaderName, &item.Value, &item.Status, &item.ExpiresAt, &item.CreatedAt, &item.UpdatedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan credential"})
			return
		}
		payloads = append(payloads, toModule2Payload(item))
	}
	c.JSON(http.StatusOK, gin.H{"credentials": payloads})
}

func (h *CredentialHandler) Upsert(c *gin.Context) {
	var in credentialUpsertInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	in.UserID = strings.TrimSpace(in.UserID)
	in.SiteID = strings.TrimSpace(in.SiteID)
	in.Status = strings.TrimSpace(in.Status)
	in.ExpiresAt = strings.TrimSpace(in.ExpiresAt)

	if in.UserID == "" || in.SiteID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "site_id, user_id, and value are required"})
		return
	}

	credType, headerName, val, errMsg := resolveCredentialInput(&in)
	if errMsg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return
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
		credID, in.UserID, in.SiteID, credType, headerName, val, in.Status, in.ExpiresAt, existingCreated, now,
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
		HeaderName:   headerName,
		Value:        val,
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

	c.JSON(http.StatusOK, gin.H{
		"credential_id": item.CredentialID,
		"user_id":       item.UserID,
		"site_id":       item.SiteID,
		"type":          item.Type,
		"header_name":   item.HeaderName,
		"value":         item.Value,
		"status":        item.Status,
		"expires_at":    item.ExpiresAt,
		"created_at":    item.CreatedAt,
		"updated_at":    item.UpdatedAt,
		"credentials":   []models.Module2CredentialPayload{toModule2Payload(item)},
	})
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
	payload := toModule2Payload(cred)
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, h.Module2CredentialURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Module2APIKey != "" {
		req.Header.Set("X-API-Key", h.Module2APIKey)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
