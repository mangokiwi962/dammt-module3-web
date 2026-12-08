package handlers

import (
	"database/sql"
	"net/http"
	"strings"
	"time"

	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// UserHandler provides admin CRUD for users and role site permissions.
type UserHandler struct {
	DB *sql.DB
}

type createUserRequest struct {
	Username     string `json:"username"`
	Email        string `json:"email"`
	Password     string `json:"password"`
	Role         string `json:"role"`
	AuthProvider string `json:"auth_provider"`
	Status       string `json:"status"`
}

type updateUserRequest struct {
	Email    *string `json:"email"`
	Password *string `json:"password"`
	Role     *string `json:"role"`
	Status   *string `json:"status"`
}

type setPermissionRequest struct {
	SiteID    string `json:"site_id"`
	CanAccess bool   `json:"can_access"`
}

func (h *UserHandler) List(c *gin.Context) {
	rows, err := h.DB.Query(
		`SELECT u.user_id, u.username, u.email, r.role_id, r.role_name, u.auth_provider, u.status, u.created_at, u.updated_at
		 FROM users u
		 JOIN roles r ON r.role_id = u.role_id
		 ORDER BY u.created_at ASC`,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list users"})
		return
	}
	defer rows.Close()

	list := make([]models.UserView, 0)
	for rows.Next() {
		var u models.UserView
		var roleID string
		if err := rows.Scan(&u.UserID, &u.Username, &u.Email, &roleID, &u.Role, &u.AuthProvider, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan user"})
			return
		}
		u.AllowedSites = loadAllowedSites(h.DB, roleID)
		list = append(list, u)
	}
	c.JSON(http.StatusOK, list)
}

func (h *UserHandler) Create(c *gin.Context) {
	var req createUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	if req.Username == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username and password are required"})
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	if req.AuthProvider == "" {
		req.AuthProvider = "local"
	}
	if req.Status == "" {
		req.Status = "active"
	}

	var roleID string
	if err := h.DB.QueryRow(`SELECT role_id FROM roles WHERE role_name = ?`, req.Role).Scan(&roleID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid role; expected 'user' or 'admin'"})
		return
	}

	var exists int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM users WHERE username = ?`, req.Username).Scan(&exists); err == nil && exists > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "username already exists"})
		return
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to hash password"})
		return
	}

	userID := "user_" + uuid.NewString()[:8]
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := h.DB.Exec(
		`INSERT INTO users (user_id, role_id, username, email, password_hash, auth_provider, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, roleID, req.Username, req.Email, string(hashBytes), req.AuthProvider, req.Status, now, now,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create user"})
		return
	}

	c.JSON(http.StatusCreated, models.UserView{
		UserID:       userID,
		Username:     req.Username,
		Email:        req.Email,
		Role:         req.Role,
		AuthProvider: req.AuthProvider,
		AllowedSites: loadAllowedSites(h.DB, roleID),
		Status:       req.Status,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
}

func (h *UserHandler) Update(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	var req updateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}

	var username, email, roleID, roleName, passwordHash, authProvider, status, createdAt string
	err := h.DB.QueryRow(
		`SELECT u.username, u.email, u.role_id, r.role_name, u.password_hash, u.auth_provider, u.status, u.created_at
		 FROM users u JOIN roles r ON r.role_id = u.role_id
		 WHERE u.user_id = ?`,
		userID,
	).Scan(&username, &email, &roleID, &roleName, &passwordHash, &authProvider, &status, &createdAt)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load user"})
		return
	}

	if req.Email != nil {
		email = strings.TrimSpace(*req.Email)
	}
	if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
		status = strings.TrimSpace(*req.Status)
	}
	if req.Role != nil && strings.TrimSpace(*req.Role) != "" {
		newRole := strings.TrimSpace(*req.Role)
		if err := h.DB.QueryRow(`SELECT role_id FROM roles WHERE role_name = ?`, newRole).Scan(&roleID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid role; expected 'user' or 'admin'"})
			return
		}
		roleName = newRole
	}
	if req.Password != nil && *req.Password != "" {
		hashBytes, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to hash password"})
			return
		}
		passwordHash = string(hashBytes)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := h.DB.Exec(
		`UPDATE users SET role_id = ?, email = ?, password_hash = ?, status = ?, updated_at = ? WHERE user_id = ?`,
		roleID, email, passwordHash, status, now, userID,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update user"})
		return
	}

	c.JSON(http.StatusOK, models.UserView{
		UserID:       userID,
		Username:     username,
		Email:        email,
		Role:         roleName,
		AuthProvider: authProvider,
		AllowedSites: loadAllowedSites(h.DB, roleID),
		Status:       status,
		CreatedAt:    createdAt,
		UpdatedAt:    now,
	})
}

func (h *UserHandler) Delete(c *gin.Context) {
	userID := strings.TrimSpace(c.Param("user_id"))
	res, err := h.DB.Exec(`DELETE FROM users WHERE user_id = ?`, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete user"})
		return
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "user deleted"})
}

func (h *UserHandler) SetRolePermission(c *gin.Context) {
	roleName := strings.TrimSpace(c.Param("role_name"))
	var req setPermissionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	req.SiteID = strings.TrimSpace(req.SiteID)
	if req.SiteID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "site_id is required"})
		return
	}

	var roleID string
	if err := h.DB.QueryRow(`SELECT role_id FROM roles WHERE role_name = ?`, roleName).Scan(&roleID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "role not found"})
		return
	}

	canAccessInt := 0
	if req.CanAccess {
		canAccessInt = 1
	}
	permID := "perm_" + uuid.NewString()[:8]
	if _, err := h.DB.Exec(
		`INSERT INTO site_permissions (permission_id, role_id, site_id, can_access)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(role_id, site_id) DO UPDATE SET can_access = excluded.can_access`,
		permID, roleID, req.SiteID, canAccessInt,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save site permission"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"role":       roleName,
		"site_id":    req.SiteID,
		"can_access": req.CanAccess,
	})
}
