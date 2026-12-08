package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// SensitiveRouteHandler manages sensitive route rules shared with Module 4.
type SensitiveRouteHandler struct {
	DB *sql.DB
}

type createSensitiveRouteRequest struct {
	SiteID   string   `json:"site_id"`
	Path     string   `json:"path"`
	Match    string   `json:"match"`
	Methods  []string `json:"methods"`
	Category string   `json:"category"`
}

func (h *SensitiveRouteHandler) List(c *gin.Context) {
	resp, err := h.buildResponse()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query sensitive routes"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *SensitiveRouteHandler) Create(c *gin.Context) {
	var req createSensitiveRouteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	req.SiteID = strings.TrimSpace(req.SiteID)
	req.Path = strings.TrimSpace(req.Path)
	req.Match = strings.TrimSpace(req.Match)
	req.Category = strings.TrimSpace(req.Category)

	if req.SiteID == "" || req.Path == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "site_id and path are required"})
		return
	}
	if req.Match == "" {
		req.Match = "prefix"
	}
	if len(req.Methods) == 0 {
		req.Methods = []string{"POST"}
	}
	if req.Category == "" {
		req.Category = "auth"
	}

	routeID := "sr_" + uuid.NewString()[:8]
	methodsJSON, _ := json.Marshal(req.Methods)
	if _, err := h.DB.Exec(
		`INSERT INTO sensitive_routes (route_id, site_id, path, match_type, methods_json, category) VALUES (?, ?, ?, ?, ?, ?)`,
		routeID, req.SiteID, req.Path, req.Match, string(methodsJSON), req.Category,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save sensitive route"})
		return
	}
	_, _, _ = db.BumpVersion(h.DB, "sensitive_routes_version")

	c.JSON(http.StatusCreated, models.SensitiveRoute{
		RouteID:  routeID,
		SiteID:   req.SiteID,
		Path:     req.Path,
		Match:    req.Match,
		Methods:  req.Methods,
		Category: req.Category,
	})
}

func (h *SensitiveRouteHandler) Delete(c *gin.Context) {
	routeID := strings.TrimSpace(c.Param("route_id"))
	res, err := h.DB.Exec(`DELETE FROM sensitive_routes WHERE route_id = ?`, routeID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete sensitive route"})
		return
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "sensitive route not found"})
		return
	}
	_, _, _ = db.BumpVersion(h.DB, "sensitive_routes_version")
	c.JSON(http.StatusOK, gin.H{"message": "sensitive route deleted"})
}

func (h *SensitiveRouteHandler) buildResponse() (models.SensitiveRoutesResponse, error) {
	version, updatedAt, _ := db.GetVersion(h.DB, "sensitive_routes_version")
	rows, err := h.DB.Query(`SELECT route_id, site_id, path, match_type, methods_json, category FROM sensitive_routes ORDER BY route_id ASC`)
	if err != nil {
		return models.SensitiveRoutesResponse{}, err
	}
	defer rows.Close()

	routes := make([]models.SensitiveRoute, 0)
	for rows.Next() {
		var r models.SensitiveRoute
		var methodsRaw string
		if err := rows.Scan(&r.RouteID, &r.SiteID, &r.Path, &r.Match, &methodsRaw, &r.Category); err != nil {
			return models.SensitiveRoutesResponse{}, err
		}
		r.Methods = decodeStringSlice(methodsRaw)
		routes = append(routes, r)
	}
	return models.SensitiveRoutesResponse{
		Version:   version,
		UpdatedAt: updatedAt,
		Routes:    routes,
	}, nil
}
