package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"m3_web_backend/internal/config"
	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
)

func setupTestRouter(t *testing.T) (*gin.Engine, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	scriptsDir := filepath.Join(tmpDir, "scripts")

	conn, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	if err := db.Seed(conn); err != nil {
		t.Fatalf("seed db: %v", err)
	}

	cfg := config.AppConfig{
		Port:           "8301",
		CookieName:     "access_token",
		JWTSecret:      "test-secret-key-at-least-32-characters-long",
		JWTTTLSeconds:  3600,
		InternalAPIKey: "internal-test-key",
		DBPath:         dbPath,
		ScriptsDir:     scriptsDir,
		AllowedOrigins: []string{"http://localhost:8300"},
	}

	r := NewRouter(conn, cfg, nil)

	adminToken := loginAndGetToken(t, r, "admin", "123456")
	userToken := loginAndGetToken(t, r, "minh", "123456")
	return r, adminToken, userToken
}

func loginAndGetToken(t *testing.T, r *gin.Engine, username, password string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("login %s failed: status=%d body=%s", username, w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.AccessToken == "" {
		t.Fatalf("missing access_token in login response: %s", w.Body.String())
	}
	return resp.AccessToken
}

func doJSON(r *gin.Engine, method, path, token, apiKey string, payload interface{}) *httptest.ResponseRecorder {
	var bodyReader *bytes.Reader
	if payload != nil {
		raw, _ := json.Marshal(payload)
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func assertErrorJSON(t *testing.T, w *httptest.ResponseRecorder, expectedCode int) {
	t.Helper()
	if w.Code != expectedCode {
		t.Fatalf("expected status %d, got %d body=%s", expectedCode, w.Code, w.Body.String())
	}
	var errResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil || errResp["error"] == "" {
		t.Fatalf("expected JSON {\"error\":\"...\"}, got %s", w.Body.String())
	}
}

func TestHealthAndAuthRBAC(t *testing.T) {
	r, adminToken, userToken := setupTestRouter(t)

	// Health endpoint
	w := doJSON(r, http.MethodGet, "/health", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("health expected 200, got %d", w.Code)
	}

	// Wrong login -> 401
	w = doJSON(r, http.MethodPost, "/api/auth/login", "", "", map[string]string{"username": "admin", "password": "wrong"})
	assertErrorJSON(t, w, http.StatusUnauthorized)

	// Cookie token vs Bearer token both work (Testcase #20)
	req := httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.AddCookie(&http.Cookie{Name: "access_token", Value: userToken})
	wCookie := httptest.NewRecorder()
	r.ServeHTTP(wCookie, req)
	if wCookie.Code != http.StatusOK {
		t.Fatalf("cookie auth expected 200, got %d body=%s", wCookie.Code, wCookie.Body.String())
	}

	// User role blocked from admin write route -> 403 (Testcase #19)
	w = doJSON(r, http.MethodPost, "/api/sites", userToken, "", map[string]interface{}{
		"site_id":    "site_docs",
		"name":       "Docs",
		"target_url": "https://example.com",
	})
	assertErrorJSON(t, w, http.StatusForbidden)

	// Check site access permissions (Testcase #18)
	w = doJSON(r, http.MethodGet, "/api/v1/auth/check-access?site_id=site_youtube", userToken, "", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("user access to site_youtube expected 403, got %d", w.Code)
	}
	w = doJSON(r, http.MethodGet, "/api/v1/auth/check-access?site_id=site_youtube", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin access to site_youtube expected 200, got %d", w.Code)
	}
}

func TestSiteCRUDValidationAndRollback(t *testing.T) {
	r, adminToken, _ := setupTestRouter(t)

	// Invalid inputs -> 400 with {"error": "..."} (Testcase #2, #8, #13)
	badCases := []map[string]interface{}{
		{"site_id": "Site-Sai", "name": "Bad", "target_url": "https://example.com"},
		{"site_id": "site_ok", "name": "Bad URL", "target_url": "khong-phai-url"},
		{"site_id": "site_ok", "name": "Bad Port", "target_url": "https://example.com", "port": 99999},
	}
	for _, bc := range badCases {
		w := doJSON(r, http.MethodPost, "/api/sites", adminToken, "", bc)
		assertErrorJSON(t, w, http.StatusBadRequest)
	}

	// Create valid site
	w := doJSON(r, http.MethodPost, "/api/sites", adminToken, "", map[string]interface{}{
		"site_id":      "site_docs",
		"name":         "Docs v1",
		"target_url":   "https://docs.example.com",
		"path_prefix":  "/docs",
		"host":         "docs.local",
		"port":         8080,
		"auth_required": true,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create site expected 201, got %d body=%s", w.Code, w.Body.String())
	}

	// Duplicate site_id -> 409
	w = doJSON(r, http.MethodPost, "/api/sites", adminToken, "", map[string]interface{}{
		"site_id":    "site_docs",
		"name":       "Duplicate",
		"target_url": "https://docs.example.com",
	})
	assertErrorJSON(t, w, http.StatusConflict)

	// Update site -> creates v2
	w = doJSON(r, http.MethodPut, "/api/sites/site_docs", adminToken, "", map[string]interface{}{
		"name":        "Docs v2",
		"target_url":  "https://new.example.com",
		"path_prefix": "/docs",
		"port":        8081,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update site expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	// Rollback to v1 -> creates v3 with v1 target_url & name (Testcase #2)
	w = doJSON(r, http.MethodPost, "/api/sites/site_docs/rollback", adminToken, "", map[string]int{"version": 1})
	if w.Code != http.StatusOK {
		t.Fatalf("rollback site expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var restored models.Site
	_ = json.Unmarshal(w.Body.Bytes(), &restored)
	if restored.Name != "Docs v1" || restored.TargetURL != "https://docs.example.com" {
		t.Fatalf("rollback did not restore v1 snapshot: %+v", restored)
	}

	w = doJSON(r, http.MethodGet, "/api/sites/site_docs/versions", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list site versions expected 200, got %d", w.Code)
	}
	var versions []models.SiteVersion
	_ = json.Unmarshal(w.Body.Bytes(), &versions)
	if len(versions) != 3 {
		t.Fatalf("expected 3 site versions after rollback, got %d", len(versions))
	}

	// Delete site -> GET no longer includes it
	w = doJSON(r, http.MethodDelete, "/api/sites/site_docs", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("delete site expected 200, got %d", w.Code)
	}
	w = doJSON(r, http.MethodGet, "/api/sites/site_docs", adminToken, "", nil)
	assertErrorJSON(t, w, http.StatusNotFound)
}

func TestScriptVersioningRollbackAndContractB(t *testing.T) {
	r, adminToken, _ := setupTestRouter(t)

	// Upload v1 via multipart/form-data (Testcase #9 & #14)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "modify_google.py")
	_, _ = fw.Write([]byte("def handle(request, response):\n    return 'v1-tieng-viet'\n"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/sites/site_google/scripts", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+adminToken)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("upload v1 expected 201, got %d body=%s", w.Code, w.Body.String())
	}

	// Reject unsupported extension and path traversal
	w = doJSON(r, http.MethodPost, "/api/sites/site_google/scripts", adminToken, "", map[string]string{
		"script_name": "../hack.py",
		"content":     "print(1)",
	})
	assertErrorJSON(t, w, http.StatusBadRequest)

	w = doJSON(r, http.MethodPost, "/api/sites/site_google/scripts", adminToken, "", map[string]string{
		"script_name": "run.exe",
		"content":     "bad",
	})
	assertErrorJSON(t, w, http.StatusBadRequest)

	// PUT creates v2
	w = doJSON(r, http.MethodPut, "/api/sites/site_google/scripts/modify_google.py", adminToken, "", map[string]string{
		"content": "def handle(request, response):\n    return 'v2'\n",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("put v2 expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	// Versions lists v1 and v2
	w = doJSON(r, http.MethodGet, "/api/sites/site_google/scripts/modify_google.py/versions", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("versions expected 200, got %d", w.Code)
	}
	var vers []models.ScriptVersion
	_ = json.Unmarshal(w.Body.Bytes(), &vers)
	if len(vers) != 2 {
		t.Fatalf("expected 2 versions, got %d", len(vers))
	}

	// Contract B returns v2
	w = doJSON(r, http.MethodGet, "/contract-b/scripts/site_google/modify_google.py", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("contract-b script expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var cb models.ContractBScriptResponse
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	decoded, _ := base64.StdEncoding.DecodeString(cb.ContentBase64)
	if cb.Version != 2 || string(decoded) != "def handle(request, response):\n    return 'v2'\n" {
		t.Fatalf("unexpected contract-b v2 response: %+v decoded=%q", cb, string(decoded))
	}

	// Rollback to v1 -> creates v3 with v1 content (Testcase #9 & #10)
	w = doJSON(r, http.MethodPost, "/api/sites/site_google/scripts/modify_google.py/rollback", adminToken, "", map[string]int{"version": 1})
	if w.Code != http.StatusOK {
		t.Fatalf("rollback expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	w = doJSON(r, http.MethodGet, "/api/internal/scripts/site_google/modify_google.py", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("internal script after rollback expected 200, got %d", w.Code)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	decoded, _ = base64.StdEncoding.DecodeString(cb.ContentBase64)
	if cb.Version != 3 || string(decoded) != "def handle(request, response):\n    return 'v1-tieng-viet'\n" {
		t.Fatalf("expected v3 carrying v1 content, got version=%d content=%q", cb.Version, string(decoded))
	}

	// Missing script -> 404
	w = doJSON(r, http.MethodGet, "/contract-b/scripts/site_google/missing.py", "", "internal-test-key", nil)
	assertErrorJSON(t, w, http.StatusNotFound)
}

func TestCredentialsUpsertAndInternalRules(t *testing.T) {
	r, adminToken, _ := setupTestRouter(t)

	// Missing API key on internal route -> 401
	w := doJSON(r, http.MethodGet, "/api/internal/credentials/site_google/user_001", "", "", nil)
	assertErrorJSON(t, w, http.StatusUnauthorized)

	// Missing pair -> 404
	w = doJSON(r, http.MethodGet, "/api/internal/credentials/site_google/user_001", "", "internal-test-key", nil)
	assertErrorJSON(t, w, http.StatusNotFound)

	// Register credential -> 201
	w = doJSON(r, http.MethodPost, "/api/internal/credentials", "", "internal-test-key", map[string]string{
		"site_id": "site_google",
		"user_id": "user_001",
		"type":    "session",
		"value":   "SID=abc",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("register credential expected 201, got %d body=%s", w.Code, w.Body.String())
	}

	// Re-register same (site_id, user_id) -> updates existing record, no duplicate (Testcase #11)
	w = doJSON(r, http.MethodPost, "/api/internal/credentials", "", "internal-test-key", map[string]string{
		"site_id": "site_google",
		"user_id": "user_001",
		"type":    "API key",
		"value":   "secret-updated",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("re-register credential expected 200 update, got %d body=%s", w.Code, w.Body.String())
	}

	w = doJSON(r, http.MethodGet, "/api/credentials", adminToken, "", nil)
	var creds []models.Credential
	_ = json.Unmarshal(w.Body.Bytes(), &creds)
	if len(creds) != 1 || creds[0].Type != "api_key" || creds[0].Value != "secret-updated" {
		t.Fatalf("expected 1 updated credential, got %+v", creds)
	}

	// Contract B config (Module 1), sensitive-routes (Module 4), traffic-rules (Module 5)
	w = doJSON(r, http.MethodGet, "/contract-b/config", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("contract-b config expected 200, got %d", w.Code)
	}
	w = doJSON(r, http.MethodGet, "/contract-b/sensitive-routes", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("contract-b sensitive-routes expected 200, got %d", w.Code)
	}
	w = doJSON(r, http.MethodGet, "/contract-b/traffic-rules", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("contract-b traffic-rules expected 200, got %d", w.Code)
	}
}
