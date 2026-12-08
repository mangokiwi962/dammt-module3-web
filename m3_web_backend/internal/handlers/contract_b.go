package handlers

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"os"
	"strings"

	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
)

// ContractBHandler serves internal config and script endpoints consumed by Module 1 and Module 2.
type ContractBHandler struct {
	DB *sql.DB
}

func (h *ContractBHandler) GetConfig(c *gin.Context) {
	version, updatedAt, _ := db.GetVersion(h.DB, "config_version")

	rows, err := h.DB.Query(
		`SELECT site_id, name, target_url, path_prefix, host, port, auth_required, assigned_scripts, status, created_at, updated_at
		 FROM sites WHERE status = 'active' ORDER BY created_at ASC`,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query active config"})
		return
	}
	defer rows.Close()

	sites := make([]models.ContractBConfigSite, 0)
	for rows.Next() {
		s, err := scanSite(rows)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan site config"})
			return
		}
		primaryScript := ""
		if len(s.AssignedScripts) > 0 {
			primaryScript = s.AssignedScripts[0]
		}
		sites = append(sites, models.ContractBConfigSite{
			SiteID:          s.SiteID,
			Name:            s.Name,
			TargetURL:       s.TargetURL,
			PathPrefix:      s.PathPrefix,
			Host:            s.Host,
			Port:            s.Port,
			AuthRequired:    s.AuthRequired,
			ScriptName:      primaryScript,
			AssignedScripts: s.AssignedScripts,
			Status:          s.Status,
		})
	}

	c.JSON(http.StatusOK, models.ContractBConfigResponse{
		Version:   version,
		UpdatedAt: updatedAt,
		Sites:     sites,
	})
}

func (h *ContractBHandler) GetScript(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))

	row := h.DB.QueryRow(
		`SELECT script_id, site_id, script_name, language, version, entry_point, file_path, status, created_at, updated_at
		 FROM scripts WHERE site_id = ? AND script_name = ? AND status = 'active'
		 ORDER BY version DESC LIMIT 1`,
		siteID, scriptName,
	)
	sv, err := scanScript(row, false)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "script not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch script metadata"})
		return
	}

	rawBytes, err := os.ReadFile(sv.FilePath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read script file"})
		return
	}

	c.JSON(http.StatusOK, models.ContractBScriptResponse{
		SiteID:        sv.SiteID,
		ScriptName:    sv.ScriptName,
		Language:      sv.Language,
		Version:       sv.Version,
		EntryPoint:    sv.EntryPoint,
		ContentBase64: base64.StdEncoding.EncodeToString(rawBytes),
		Status:        sv.Status,
	})
}
