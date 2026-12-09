package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"m3_web_backend/internal/auth"
	"m3_web_backend/internal/config"
	"m3_web_backend/internal/middleware"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// AuthHandler provides login, logout, verify, and site-access endpoints for Web UI, Minh, and Module 1.
type AuthHandler struct {
	DB  *sql.DB
	Cfg config.AppConfig
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username and password are required"})
		return
	}

	var userID, roleID, roleName, email, passwordHash, authProvider, status, createdAt, updatedAt string
	err := h.DB.QueryRow(
		`SELECT u.user_id, u.role_id, r.role_name, u.email, u.password_hash, u.auth_provider, u.status, u.created_at, u.updated_at
		 FROM users u
		 JOIN roles r ON r.role_id = u.role_id
		 WHERE u.username = ?`,
		req.Username,
	).Scan(&userID, &roleID, &roleName, &email, &passwordHash, &authProvider, &status, &createdAt, &updatedAt)
	if err == sql.ErrNoRows || status != "active" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid username or password"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query user"})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(req.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid username or password"})
		return
	}

	token, err := auth.GenerateJWT(h.Cfg.JWTSecret, userID, req.Username, roleName, h.Cfg.JWTTTLSeconds)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create access token"})
		return
	}

	allowedSites := loadAllowedSites(h.DB, roleID)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(h.Cfg.CookieName, token, h.Cfg.JWTTTLSeconds, "/", "", false, true)
	if h.Cfg.CookieName != "m3_token" {
		c.SetCookie("m3_token", token, h.Cfg.JWTTTLSeconds, "/", "", false, true)
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   h.Cfg.JWTTTLSeconds,
		"user": models.UserView{
			UserID:       userID,
			Username:     req.Username,
			Email:        email,
			Role:         roleName,
			AuthProvider: authProvider,
			AllowedSites: allowedSites,
			Status:       status,
			CreatedAt:    createdAt,
			UpdatedAt:    updatedAt,
		},
	})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(h.Cfg.CookieName, "", -1, "/", "", false, true)
	if h.Cfg.CookieName != "m3_token" {
		c.SetCookie("m3_token", "", -1, "/", "", false, true)
	}
	c.JSON(http.StatusOK, gin.H{"message": "logged out"})
}

// Verify handles both GET /api/auth/verify?site_id=... (Module 1 Row 9) and /api/v1/auth/verify.
func (h *AuthHandler) Verify(c *gin.Context) {
	tokenString := middleware.ExtractToken(c, h.Cfg.CookieName)
	if tokenString == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":     "missing or invalid bearer token",
			"login_url": h.Cfg.LoginURL,
		})
		return
	}
	claims, err := auth.ValidateJWT(h.Cfg.JWTSecret, tokenString)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":     "invalid or expired token",
			"login_url": h.Cfg.LoginURL,
		})
		return
	}

	if siteID := strings.TrimSpace(c.Query("site_id")); siteID != "" {
		if !checkUserSiteAccess(h.DB, claims.Subject, siteID) {
			c.JSON(http.StatusForbidden, gin.H{
				"error":   "forbidden: user does not have access to this site",
				"allowed": false,
				"site_id": siteID,
			})
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"valid":    true,
		"user_id":  claims.Subject,
		"username": claims.Username,
		"role":     claims.Role,
		"roles":    []string{claims.Role},
	})
}

func (h *AuthHandler) Me(c *gin.Context) {
	userID, _ := c.Get(middleware.ContextUserID)
	var u models.UserView
	var roleID string
	err := h.DB.QueryRow(
		`SELECT u.user_id, u.username, u.email, r.role_id, r.role_name, u.auth_provider, u.status, u.created_at, u.updated_at
		 FROM users u
		 JOIN roles r ON r.role_id = u.role_id
		 WHERE u.user_id = ?`,
		userID,
	).Scan(&u.UserID, &u.Username, &u.Email, &roleID, &u.Role, &u.AuthProvider, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load profile"})
		return
	}
	u.AllowedSites = loadAllowedSites(h.DB, roleID)
	c.JSON(http.StatusOK, u)
}

func (h *AuthHandler) CheckAccess(c *gin.Context) {
	tokenString := middleware.ExtractToken(c, h.Cfg.CookieName)
	if tokenString == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid bearer token"})
		return
	}
	claims, err := auth.ValidateJWT(h.Cfg.JWTSecret, tokenString)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
		return
	}
	siteID := strings.TrimSpace(c.Query("site_id"))
	if siteID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing site_id"})
		return
	}

	allowed := checkUserSiteAccess(h.DB, claims.Subject, siteID)
	resp := gin.H{
		"allowed": allowed,
		"site_id": siteID,
	}
	if !allowed {
		c.JSON(http.StatusForbidden, resp)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func checkUserSiteAccess(conn *sql.DB, userID, siteID string) bool {
	var roleID, roleName, status string
	err := conn.QueryRow(
		`SELECT u.role_id, r.role_name, u.status
		 FROM users u
		 JOIN roles r ON r.role_id = u.role_id
		 WHERE u.user_id = ?`,
		userID,
	).Scan(&roleID, &roleName, &status)
	if err != nil || status != "active" {
		return false
	}
	if roleName == "admin" {
		return true
	}
	var canAccess int
	err = conn.QueryRow(
		`SELECT can_access FROM site_permissions WHERE role_id = ? AND site_id = ?`,
		roleID, siteID,
	).Scan(&canAccess)
	if err != nil {
		return false
	}
	return canAccess == 1
}

func loadAllowedSites(conn *sql.DB, roleID string) []string {
	rows, err := conn.Query(
		`SELECT site_id FROM site_permissions WHERE role_id = ? AND can_access = 1 ORDER BY site_id`,
		roleID,
	)
	if err != nil {
		return []string{}
	}
	defer rows.Close()

	sites := make([]string, 0)
	for rows.Next() {
		var siteID string
		if err := rows.Scan(&siteID); err == nil {
			sites = append(sites, siteID)
		}
	}
	return sites
}

func decodeStringSlice(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}
