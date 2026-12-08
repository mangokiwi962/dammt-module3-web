package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
)

var validSiteIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

// SiteHandler manages CRUD, versioning, and rollback for proxy sites.
type SiteHandler struct {
	DB         *sql.DB
	ScriptsDir string
}

type siteUpsertInput struct {
	SiteID          string   `json:"site_id"`
	Name            string   `json:"name"`
	TargetURL       string   `json:"target_url"`
	PathPrefix      string   `json:"path_prefix"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	AuthRequired    *bool    `json:"auth_required"`
	AssignedScripts []string `json:"assigned_scripts"`
	Status          string   `json:"status"`
}

type rollbackRequest struct {
	Version int `json:"version"`
}

func validateSiteInput(in *siteUpsertInput, isCreate bool) string {
	in.SiteID = strings.TrimSpace(in.SiteID)
	in.Name = strings.TrimSpace(in.Name)
	in.TargetURL = strings.TrimSpace(in.TargetURL)
	in.PathPrefix = strings.TrimSpace(in.PathPrefix)
	in.Host = strings.TrimSpace(in.Host)
	in.Status = strings.TrimSpace(in.Status)

	if isCreate {
		if in.SiteID == "" {
			return "site_id is required"
		}
		if !validSiteIDPattern.MatchString(in.SiteID) {
			return "site_id must be 2-64 lowercase alphanumeric characters, '-' or '_'"
		}
	}
	if in.Name == "" {
		return "name is required"
	}
	if in.TargetURL == "" {
		return "target_url is required"
	}
	parsed, err := url.ParseRequestURI(in.TargetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "target_url must be a valid http:// or https:// URL"
	}
	if in.Port < 0 || in.Port > 65535 {
		return "port must be between 1 and 65535"
	}
	if in.PathPrefix != "" && !strings.HasPrefix(in.PathPrefix, "/") {
		return "path_prefix must start with '/'"
	}
	if in.Status == "" {
		in.Status = "active"
	} else if in.Status != "active" && in.Status != "inactive" {
		return "status must be 'active' or 'inactive'"
	}
	if in.AssignedScripts == nil {
		in.AssignedScripts = []string{}
	}
	return ""
}

func (h *SiteHandler) List(c *gin.Context) {
	rows, err := h.DB.Query(
		`SELECT site_id, name, target_url, path_prefix, host, port, auth_required, assigned_scripts, status, created_at, updated_at
		 FROM sites ORDER BY created_at ASC`,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query sites"})
		return
	}
	defer rows.Close()

	sites := make([]models.Site, 0)
	for rows.Next() {
		s, err := scanSite(rows)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan site"})
			return
		}
		sites = append(sites, s)
	}
	c.JSON(http.StatusOK, sites)
}

func (h *SiteHandler) Get(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	site, err := h.findSite(siteID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch site"})
		return
	}
	c.JSON(http.StatusOK, site)
}

func (h *SiteHandler) Create(c *gin.Context) {
	var in siteUpsertInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	if msg := validateSiteInput(&in, true); msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return
	}

	var exists int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM sites WHERE site_id = ?`, in.SiteID).Scan(&exists); err == nil && exists > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "site_id already exists"})
		return
	}

	authReq := false
	if in.AuthRequired != nil {
		authReq = *in.AuthRequired
	}
	now := time.Now().UTC().Format(time.RFC3339)
	site := models.Site{
		SiteID:          in.SiteID,
		Name:            in.Name,
		TargetURL:       in.TargetURL,
		PathPrefix:      in.PathPrefix,
		Host:            in.Host,
		Port:            in.Port,
		AuthRequired:    authReq,
		AssignedScripts: in.AssignedScripts,
		Status:          in.Status,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	scriptsJSON, _ := json.Marshal(site.AssignedScripts)
	if _, err := h.DB.Exec(
		`INSERT INTO sites (site_id, name, target_url, path_prefix, host, port, auth_required, assigned_scripts, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		site.SiteID, site.Name, site.TargetURL, site.PathPrefix, site.Host, site.Port, boolToInt(site.AuthRequired), string(scriptsJSON), site.Status, site.CreatedAt, site.UpdatedAt,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save site"})
		return
	}

	_ = h.recordSiteVersion(site, []string{"initial"})
	_, _, _ = db.BumpVersion(h.DB, "config_version")
	c.JSON(http.StatusCreated, site)
}

func (h *SiteHandler) Update(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	existing, err := h.findSite(siteID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load site"})
		return
	}

	var in siteUpsertInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	in.SiteID = siteID
	if in.AssignedScripts == nil {
		in.AssignedScripts = existing.AssignedScripts
	}
	if msg := validateSiteInput(&in, false); msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return
	}

	authReq := existing.AuthRequired
	if in.AuthRequired != nil {
		authReq = *in.AuthRequired
	}
	now := time.Now().UTC().Format(time.RFC3339)
	updated := models.Site{
		SiteID:          siteID,
		Name:            in.Name,
		TargetURL:       in.TargetURL,
		PathPrefix:      in.PathPrefix,
		Host:            in.Host,
		Port:            in.Port,
		AuthRequired:    authReq,
		AssignedScripts: in.AssignedScripts,
		Status:          in.Status,
		CreatedAt:       existing.CreatedAt,
		UpdatedAt:       now,
	}

	changed := diffSiteFields(existing, updated)
	scriptsJSON, _ := json.Marshal(updated.AssignedScripts)
	if _, err := h.DB.Exec(
		`UPDATE sites SET name = ?, target_url = ?, path_prefix = ?, host = ?, port = ?, auth_required = ?, assigned_scripts = ?, status = ?, updated_at = ?
		 WHERE site_id = ?`,
		updated.Name, updated.TargetURL, updated.PathPrefix, updated.Host, updated.Port, boolToInt(updated.AuthRequired), string(scriptsJSON), updated.Status, updated.UpdatedAt, siteID,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update site"})
		return
	}

	_ = h.recordSiteVersion(updated, changed)
	_, _, _ = db.BumpVersion(h.DB, "config_version")
	c.JSON(http.StatusOK, updated)
}

func (h *SiteHandler) Delete(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	res, err := h.DB.Exec(`DELETE FROM sites WHERE site_id = ?`, siteID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete site"})
		return
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}

	_, _ = h.DB.Exec(`DELETE FROM site_versions WHERE site_id = ?`, siteID)
	_, _ = h.DB.Exec(`DELETE FROM sensitive_routes WHERE site_id = ?`, siteID)
	if h.ScriptsDir != "" {
		_ = os.RemoveAll(filepath.Join(h.ScriptsDir, siteID))
	}
	_, _, _ = db.BumpVersion(h.DB, "config_version")
	c.JSON(http.StatusOK, gin.H{"message": "site deleted"})
}

func (h *SiteHandler) ListVersions(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	rows, err := h.DB.Query(
		`SELECT version, site_id, snapshot_json, changed_fields, created_at
		 FROM site_versions WHERE site_id = ? ORDER BY version DESC`,
		siteID,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load site versions"})
		return
	}
	defer rows.Close()

	versions := make([]models.SiteVersion, 0)
	for rows.Next() {
		var sv models.SiteVersion
		var snapRaw, changedRaw string
		if err := rows.Scan(&sv.Version, &sv.SiteID, &snapRaw, &changedRaw, &sv.CreatedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan site version"})
			return
		}
		_ = json.Unmarshal([]byte(snapRaw), &sv.Snapshot)
		if sv.Snapshot.AssignedScripts == nil {
			sv.Snapshot.AssignedScripts = []string{}
		}
		sv.ChangedFields = decodeStringSlice(changedRaw)
		versions = append(versions, sv)
	}
	if len(versions) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "no version history found for site"})
		return
	}
	c.JSON(http.StatusOK, versions)
}

func (h *SiteHandler) Rollback(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	var req rollbackRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Version <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid version (> 0) is required"})
		return
	}

	var snapRaw string
	err := h.DB.QueryRow(
		`SELECT snapshot_json FROM site_versions WHERE site_id = ? AND version = ?`,
		siteID, req.Version,
	).Scan(&snapRaw)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "target site version not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load target version"})
		return
	}

	var restored models.Site
	if err := json.Unmarshal([]byte(snapRaw), &restored); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "corrupted site version snapshot"})
		return
	}
	if restored.AssignedScripts == nil {
		restored.AssignedScripts = []string{}
	}

	existing, err := h.findSite(siteID)
	if err == nil {
		restored.CreatedAt = existing.CreatedAt
	}
	restored.SiteID = siteID
	restored.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	scriptsJSON, _ := json.Marshal(restored.AssignedScripts)
	if _, err := h.DB.Exec(
		`UPDATE sites SET name = ?, target_url = ?, path_prefix = ?, host = ?, port = ?, auth_required = ?, assigned_scripts = ?, status = ?, updated_at = ?
		 WHERE site_id = ?`,
		restored.Name, restored.TargetURL, restored.PathPrefix, restored.Host, restored.Port, boolToInt(restored.AuthRequired), string(scriptsJSON), restored.Status, restored.UpdatedAt, siteID,
	); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to rollback site"})
		return
	}

	_ = h.recordSiteVersion(restored, []string{"rollback_to_v" + itoa(req.Version)})
	_, _, _ = db.BumpVersion(h.DB, "config_version")
	c.JSON(http.StatusOK, restored)
}

func (h *SiteHandler) findSite(siteID string) (models.Site, error) {
	row := h.DB.QueryRow(
		`SELECT site_id, name, target_url, path_prefix, host, port, auth_required, assigned_scripts, status, created_at, updated_at
		 FROM sites WHERE site_id = ?`,
		siteID,
	)
	return scanSite(row)
}

func (h *SiteHandler) recordSiteVersion(site models.Site, changed []string) error {
	var maxVer int
	_ = h.DB.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM site_versions WHERE site_id = ?`, site.SiteID).Scan(&maxVer)
	nextVer := maxVer + 1
	snapBytes, _ := json.Marshal(site)
	changedBytes, _ := json.Marshal(changed)
	_, err := h.DB.Exec(
		`INSERT INTO site_versions (site_id, version, snapshot_json, changed_fields, created_at) VALUES (?, ?, ?, ?, ?)`,
		site.SiteID, nextVer, string(snapBytes), string(changedBytes), site.UpdatedAt,
	)
	return err
}

type siteScanner interface {
	Scan(dest ...interface{}) error
}

func scanSite(s siteScanner) (models.Site, error) {
	var site models.Site
	var authInt int
	var scriptsRaw string
	err := s.Scan(
		&site.SiteID, &site.Name, &site.TargetURL, &site.PathPrefix, &site.Host,
		&site.Port, &authInt, &scriptsRaw, &site.Status, &site.CreatedAt, &site.UpdatedAt,
	)
	if err != nil {
		return models.Site{}, err
	}
	site.AuthRequired = authInt == 1
	site.AssignedScripts = decodeStringSlice(scriptsRaw)
	return site, nil
}

func diffSiteFields(a, b models.Site) []string {
	changed := make([]string, 0)
	if a.Name != b.Name {
		changed = append(changed, "name")
	}
	if a.TargetURL != b.TargetURL {
		changed = append(changed, "target_url")
	}
	if a.PathPrefix != b.PathPrefix {
		changed = append(changed, "path_prefix")
	}
	if a.Host != b.Host {
		changed = append(changed, "host")
	}
	if a.Port != b.Port {
		changed = append(changed, "port")
	}
	if a.AuthRequired != b.AuthRequired {
		changed = append(changed, "auth_required")
	}
	if a.Status != b.Status {
		changed = append(changed, "status")
	}
	if len(changed) == 0 {
		changed = append(changed, "updated")
	}
	return changed
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
