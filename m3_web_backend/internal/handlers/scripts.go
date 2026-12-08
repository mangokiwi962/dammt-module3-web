package handlers

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

var validScriptNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.(py|php|js)$`)

// ScriptHandler manages script upload, versioning, rollback, and disk storage.
type ScriptHandler struct {
	DB         *sql.DB
	ScriptsDir string
}

type scriptInput struct {
	ScriptName string
	Language   string
	EntryPoint string
	Content    string
}

type scriptJSONBody struct {
	ScriptName    string `json:"script_name"`
	Language      string `json:"language"`
	EntryPoint    string `json:"entry_point"`
	Content       string `json:"content"`
	ContentBase64 string `json:"content_base64"`
}

func detectScriptLanguage(scriptName string) (string, string, bool) {
	if strings.Contains(scriptName, "..") || strings.ContainsAny(scriptName, `/\`) {
		return "", "", false
	}
	if !validScriptNamePattern.MatchString(scriptName) {
		return "", "", false
	}
	ext := strings.ToLower(filepath.Ext(scriptName))
	switch ext {
	case ".py":
		return "python", "handle(request, response)", true
	case ".php":
		return "php", "handle($request, $response)", true
	case ".js":
		return "javascript", "handle(request, response)", true
	default:
		return "", "", false
	}
}

func parseScriptRequest(c *gin.Context, defaultName string) (scriptInput, string) {
	ct := strings.ToLower(c.GetHeader("Content-Type"))
	var in scriptInput

	if strings.HasPrefix(ct, "multipart/form-data") {
		in.ScriptName = strings.TrimSpace(c.PostForm("script_name"))
		in.EntryPoint = strings.TrimSpace(c.PostForm("entry_point"))
		contentField := c.PostForm("content")

		fileHeader, err := c.FormFile("file")
		if err == nil && fileHeader != nil {
			if in.ScriptName == "" {
				in.ScriptName = strings.TrimSpace(filepath.Base(fileHeader.Filename))
			}
			f, err := fileHeader.Open()
			if err != nil {
				return in, "failed to read uploaded file"
			}
			defer f.Close()
			raw, err := io.ReadAll(io.LimitReader(f, 2*1024*1024))
			if err != nil {
				return in, "failed to read file bytes"
			}
			in.Content = string(raw)
		} else {
			in.Content = contentField
		}
	} else {
		var body scriptJSONBody
		if err := c.ShouldBindJSON(&body); err != nil {
			return in, "invalid JSON request body"
		}
		in.ScriptName = strings.TrimSpace(body.ScriptName)
		in.Language = strings.TrimSpace(body.Language)
		in.EntryPoint = strings.TrimSpace(body.EntryPoint)
		if body.Content != "" {
			in.Content = body.Content
		} else if body.ContentBase64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(body.ContentBase64)
			if err != nil {
				return in, "invalid content_base64"
			}
			in.Content = string(decoded)
		}
	}

	if in.ScriptName == "" {
		in.ScriptName = defaultName
	}
	lang, defaultEntry, ok := detectScriptLanguage(in.ScriptName)
	if !ok {
		return in, "invalid script_name; must match safe name ending in .py, .php, or .js"
	}
	if in.Language == "" {
		in.Language = lang
	}
	if in.EntryPoint == "" {
		in.EntryPoint = defaultEntry
	}
	if strings.TrimSpace(in.Content) == "" {
		return in, "script content cannot be empty"
	}
	return in, ""
}

func (h *ScriptHandler) List(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	if !h.siteExists(siteID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}

	rows, err := h.DB.Query(
		`SELECT script_id, site_id, script_name, language, version, entry_point, file_path, status, created_at, updated_at
		 FROM scripts WHERE site_id = ? AND status = 'active' ORDER BY script_name ASC`,
		siteID,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list scripts"})
		return
	}
	defer rows.Close()

	out := make([]models.ScriptVersion, 0)
	for rows.Next() {
		sv, err := scanScript(rows, true)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan script"})
			return
		}
		out = append(out, sv)
	}
	c.JSON(http.StatusOK, out)
}

func (h *ScriptHandler) Create(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	if !h.siteExists(siteID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}

	in, errMsg := parseScriptRequest(c, "")
	if errMsg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return
	}

	var count int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM scripts WHERE site_id = ? AND script_name = ?`, siteID, in.ScriptName).Scan(&count); err == nil && count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "script already exists; use PUT to upload a new version"})
		return
	}

	sv, err := h.saveNewVersion(siteID, in, 1)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store script"})
		return
	}
	c.JSON(http.StatusCreated, sv)
}

func (h *ScriptHandler) Get(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))

	row := h.DB.QueryRow(
		`SELECT script_id, site_id, script_name, language, version, entry_point, file_path, status, created_at, updated_at
		 FROM scripts WHERE site_id = ? AND script_name = ? AND status = 'active'
		 ORDER BY version DESC LIMIT 1`,
		siteID, scriptName,
	)
	sv, err := scanScript(row, true)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "active script not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load script"})
		return
	}
	c.JSON(http.StatusOK, sv)
}

func (h *ScriptHandler) Update(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))
	if !h.siteExists(siteID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "site not found"})
		return
	}

	in, errMsg := parseScriptRequest(c, scriptName)
	if errMsg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return
	}
	in.ScriptName = scriptName

	var maxVer int
	_ = h.DB.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM scripts WHERE site_id = ? AND script_name = ?`, siteID, scriptName).Scan(&maxVer)
	if maxVer == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "script not found"})
		return
	}

	sv, err := h.saveNewVersion(siteID, in, maxVer+1)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save new script version"})
		return
	}
	c.JSON(http.StatusOK, sv)
}

func (h *ScriptHandler) Versions(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))

	rows, err := h.DB.Query(
		`SELECT script_id, site_id, script_name, language, version, entry_point, file_path, status, created_at, updated_at
		 FROM scripts WHERE site_id = ? AND script_name = ? ORDER BY version DESC`,
		siteID, scriptName,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query script versions"})
		return
	}
	defer rows.Close()

	versions := make([]models.ScriptVersion, 0)
	for rows.Next() {
		sv, err := scanScript(rows, true)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan script version"})
			return
		}
		versions = append(versions, sv)
	}
	if len(versions) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "script not found"})
		return
	}
	c.JSON(http.StatusOK, versions)
}

func (h *ScriptHandler) Rollback(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))

	var req rollbackRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Version <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid version (> 0) is required"})
		return
	}

	row := h.DB.QueryRow(
		`SELECT script_id, site_id, script_name, language, version, entry_point, file_path, status, created_at, updated_at
		 FROM scripts WHERE site_id = ? AND script_name = ? AND version = ?`,
		siteID, scriptName, req.Version,
	)
	target, err := scanScript(row, true)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "target script version not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read target script version"})
		return
	}

	var maxVer int
	_ = h.DB.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM scripts WHERE site_id = ? AND script_name = ?`, siteID, scriptName).Scan(&maxVer)

	sv, err := h.saveNewVersion(siteID, scriptInput{
		ScriptName: scriptName,
		Language:   target.Language,
		EntryPoint: target.EntryPoint,
		Content:    target.Content,
	}, maxVer+1)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to rollback script"})
		return
	}
	c.JSON(http.StatusOK, sv)
}

func (h *ScriptHandler) Delete(c *gin.Context) {
	siteID := strings.TrimSpace(c.Param("site_id"))
	scriptName := strings.TrimSpace(c.Param("script_name"))

	rows, err := h.DB.Query(`SELECT file_path FROM scripts WHERE site_id = ? AND script_name = ?`, siteID, scriptName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to look up script files"})
		return
	}
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil {
			paths = append(paths, p)
		}
	}
	rows.Close()

	res, err := h.DB.Exec(`DELETE FROM scripts WHERE site_id = ? AND script_name = ?`, siteID, scriptName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete script"})
		return
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "script not found"})
		return
	}

	for _, p := range paths {
		_ = os.Remove(p)
	}
	_ = h.syncAssignedScripts(siteID)
	_, _, _ = db.BumpVersion(h.DB, "config_version")
	c.JSON(http.StatusOK, gin.H{"message": "script deleted"})
}

func (h *ScriptHandler) saveNewVersion(siteID string, in scriptInput, version int) (models.ScriptVersion, error) {
	siteDir := filepath.Join(h.ScriptsDir, siteID)
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		return models.ScriptVersion{}, err
	}
	fileName := fmt.Sprintf("%s.v%d", in.ScriptName, version)
	filePath := filepath.Join(siteDir, fileName)
	if err := os.WriteFile(filePath, []byte(in.Content), 0o644); err != nil {
		return models.ScriptVersion{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	scriptID := "scr_" + uuid.NewString()[:8]

	tx, err := h.DB.Begin()
	if err != nil {
		return models.ScriptVersion{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`UPDATE scripts SET status = 'inactive', updated_at = ? WHERE site_id = ? AND script_name = ? AND status = 'active'`,
		now, siteID, in.ScriptName,
	); err != nil {
		return models.ScriptVersion{}, err
	}

	if _, err := tx.Exec(
		`INSERT INTO scripts (script_id, site_id, script_name, language, version, file_path, entry_point, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
		scriptID, siteID, in.ScriptName, in.Language, version, filePath, in.EntryPoint, now, now,
	); err != nil {
		return models.ScriptVersion{}, err
	}

	if err := tx.Commit(); err != nil {
		return models.ScriptVersion{}, err
	}

	_ = h.syncAssignedScripts(siteID)
	_, _, _ = db.BumpVersion(h.DB, "config_version")

	return models.ScriptVersion{
		ScriptID:   scriptID,
		SiteID:     siteID,
		ScriptName: in.ScriptName,
		Language:   in.Language,
		Version:    version,
		EntryPoint: in.EntryPoint,
		FilePath:   filePath,
		Content:    in.Content,
		Status:     "active",
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

func (h *ScriptHandler) syncAssignedScripts(siteID string) error {
	rows, err := h.DB.Query(
		`SELECT DISTINCT script_name FROM scripts WHERE site_id = ? AND status = 'active' ORDER BY script_name ASC`,
		siteID,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	names := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			names = append(names, name)
		}
	}
	raw, _ := json.Marshal(names)
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = h.DB.Exec(`UPDATE sites SET assigned_scripts = ?, updated_at = ? WHERE site_id = ?`, string(raw), now, siteID)
	return err
}

func (h *ScriptHandler) siteExists(siteID string) bool {
	var count int
	err := h.DB.QueryRow(`SELECT COUNT(1) FROM sites WHERE site_id = ?`, siteID).Scan(&count)
	return err == nil && count > 0
}

func scanScript(s siteScanner, includeContent bool) (models.ScriptVersion, error) {
	var sv models.ScriptVersion
	err := s.Scan(
		&sv.ScriptID, &sv.SiteID, &sv.ScriptName, &sv.Language,
		&sv.Version, &sv.EntryPoint, &sv.FilePath, &sv.Status, &sv.CreatedAt, &sv.UpdatedAt,
	)
	if err != nil {
		return models.ScriptVersion{}, err
	}
	if includeContent && sv.FilePath != "" {
		if raw, err := os.ReadFile(sv.FilePath); err == nil {
			sv.Content = string(raw)
		}
	}
	return sv, nil
}

func itoa(v int) string {
	return strconv.Itoa(v)
}
