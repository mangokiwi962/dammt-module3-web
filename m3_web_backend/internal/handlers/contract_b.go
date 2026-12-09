package handlers

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"os"
	"strconv"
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

	rows, err := h.DB.Query(`SELECT ` + siteSelectColumns + ` FROM sites ORDER BY created_at ASC`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query site config"})
		return
	}
	defer rows.Close()

	sites := make([]models.InternalSiteConfig, 0)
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
		hosts := []string{}
		if strings.TrimSpace(s.Host) != "" {
			hosts = []string{s.Host}
		}
		ports := []int{}
		if s.Port > 0 {
			ports = []int{s.Port}
		}

		sites = append(sites, models.InternalSiteConfig{
			SiteID:                 s.SiteID,
			Name:                   s.Name,
			Enabled:                s.Status == "active",
			Status:                 s.Status,
			TargetURL:              s.TargetURL,
			Upstream:               s.TargetURL,
			PathPrefix:             s.PathPrefix,
			StripPathPrefix:        s.StripPathPrefix,
			Host:                   s.Host,
			Hosts:                  hosts,
			Port:                   s.Port,
			Ports:                  ports,
			ScriptName:             primaryScript,
			AssignedScripts:        s.AssignedScripts,
			Intercept:              primaryScript != "",
			AuthRequired:           s.AuthRequired,
			AssetProxyEnabled:      s.AssetProxyEnabled,
			FlareSolverrEnabled:    s.FlareSolverrEnabled,
			FlareSolverrMaxTimeout: s.FlareSolverrMaxTimeout,
			ContractATimeoutMs:     s.ContractATimeoutMs,
			MaxInterceptBodyBytes:  s.MaxInterceptBodyBytes,
			CredentialInjection:    s.CredentialInjection,
			CredType:               s.CredType,
			CacheTTLSeconds:        s.CacheTTLSeconds,
		})
	}

	c.JSON(http.StatusOK, models.InternalSitesResponse{
		Version:   "v" + strconv.Itoa(version),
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
		Content:       string(rawBytes),
		ContentBase64: base64.StdEncoding.EncodeToString(rawBytes),
		Status:        sv.Status,
	})
}
