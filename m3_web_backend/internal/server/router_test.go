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
	"time"

	"m3_web_backend/internal/config"
	"m3_web_backend/internal/db"
	"m3_web_backend/internal/models"

	"github.com/gin-gonic/gin"
)

func setupTestRouter(t *testing.T, opts ...func(*config.AppConfig)) (*gin.Engine, string, string) {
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
		Port:                  "8301",
		CookieName:            "access_token",
		LoginURL:              "http://localhost:8300/login",
		JWTSecret:             "test-secret-key-at-least-32-characters-long",
		JWTTTLSeconds:         3600,
		InternalAPIKey:        "internal-test-key",
		RequireInternalAPIKey: false,
		DBPath:                dbPath,
		ScriptsDir:            scriptsDir,
		AllowedOrigins:        []string{"http://localhost:8300"},
	}
	for _, fn := range opts {
		fn(&cfg)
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
	var errResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil || errResp["error"] == "" || errResp["error"] == nil {
		t.Fatalf("expected JSON {\"error\":\"...\"}, got %s", w.Body.String())
	}
}

func TestHealthAuthVerifyAndRBAC(t *testing.T) {
	r, adminToken, userToken := setupTestRouter(t)

	// Health endpoint
	w := doJSON(r, http.MethodGet, "/health", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("health expected 200, got %d", w.Code)
	}

	// Wrong login -> 401
	w = doJSON(r, http.MethodPost, "/api/auth/login", "", "", map[string]string{"username": "admin", "password": "wrong"})
	assertErrorJSON(t, w, http.StatusUnauthorized)

	// Login sets both access_token and m3_token cookies (Module 1 Row 9)
	wLogin := doJSON(r, http.MethodPost, "/api/auth/login", "", "", map[string]string{"username": "minh", "password": "123456"})
	hasM3Cookie := false
	for _, ck := range wLogin.Result().Cookies() {
		if ck.Name == "m3_token" && ck.Value != "" {
			hasM3Cookie = true
		}
	}
	if !hasM3Cookie {
		t.Fatalf("expected m3_token cookie set on login")
	}

	// Module 1 GET /api/auth/verify?site_id=... via m3_token cookie (Row 9)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/verify?site_id=site_google", nil)
	req.AddCookie(&http.Cookie{Name: "m3_token", Value: userToken})
	wVerify := httptest.NewRecorder()
	r.ServeHTTP(wVerify, req)
	if wVerify.Code != http.StatusOK {
		t.Fatalf("m3_token verify expected 200, got %d body=%s", wVerify.Code, wVerify.Body.String())
	}
	var verifyBody struct {
		UserID   string   `json:"user_id"`
		Username string   `json:"username"`
		Roles    []string `json:"roles"`
	}
	_ = json.Unmarshal(wVerify.Body.Bytes(), &verifyBody)
	if verifyBody.UserID != "user_001" || verifyBody.Username != "minh" || len(verifyBody.Roles) != 1 || verifyBody.Roles[0] != "user" {
		t.Fatalf("unexpected /api/auth/verify payload: %s", wVerify.Body.String())
	}

	// Missing token -> 401 with login_url
	w = doJSON(r, http.MethodGet, "/api/auth/verify?site_id=site_google", "", "", nil)
	assertErrorJSON(t, w, http.StatusUnauthorized)

	// Forbidden site -> 403
	w = doJSON(r, http.MethodGet, "/api/auth/verify?site_id=site_youtube", userToken, "", nil)
	assertErrorJSON(t, w, http.StatusForbidden)

	// Admin allowed on site_youtube -> 200
	w = doJSON(r, http.MethodGet, "/api/auth/verify?site_id=site_youtube", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin verify on site_youtube expected 200, got %d", w.Code)
	}

	// User role blocked from admin write route -> 403 (Testcase #19)
	w = doJSON(r, http.MethodPost, "/api/sites", userToken, "", map[string]interface{}{
		"site_id":    "site_docs",
		"name":       "Docs",
		"target_url": "https://example.com",
	})
	assertErrorJSON(t, w, http.StatusForbidden)
}

func TestSiteCRUDValidationAndRollback(t *testing.T) {
	r, adminToken, _ := setupTestRouter(t)

	badCases := []map[string]interface{}{
		{"site_id": "Site-Sai", "name": "Bad", "target_url": "https://example.com"},
		{"site_id": "site_ok", "name": "Bad URL", "target_url": "khong-phai-url"},
		{"site_id": "site_ok", "name": "Bad Port", "target_url": "https://example.com", "port": 99999},
	}
	for _, bc := range badCases {
		w := doJSON(r, http.MethodPost, "/api/sites", adminToken, "", bc)
		assertErrorJSON(t, w, http.StatusBadRequest)
	}

	w := doJSON(r, http.MethodPost, "/api/sites", adminToken, "", map[string]interface{}{
		"site_id":                 "site_docs",
		"name":                    "Docs v1",
		"target_url":              "https://docs.example.com",
		"path_prefix":             "/docs",
		"host":                    "docs.local",
		"port":                    8080,
		"auth_required":           true,
		"credential_injection":    true,
		"cred_type":               []string{"api_key"},
		"contract_a_timeout_ms":   8000,
		"max_intercept_body_bytes": 524288,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create site expected 201, got %d body=%s", w.Code, w.Body.String())
	}

	w = doJSON(r, http.MethodPost, "/api/sites", adminToken, "", map[string]interface{}{
		"site_id":    "site_docs",
		"name":       "Duplicate",
		"target_url": "https://docs.example.com",
	})
	assertErrorJSON(t, w, http.StatusConflict)

	w = doJSON(r, http.MethodPut, "/api/sites/site_docs", adminToken, "", map[string]interface{}{
		"name":        "Docs v2",
		"target_url":  "https://new.example.com",
		"path_prefix": "/docs",
		"port":        8081,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update site expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	w = doJSON(r, http.MethodPost, "/api/sites/site_docs/rollback", adminToken, "", map[string]int{"version": 1})
	if w.Code != http.StatusOK {
		t.Fatalf("rollback site expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var restored models.Site
	_ = json.Unmarshal(w.Body.Bytes(), &restored)
	if restored.Name != "Docs v1" || restored.TargetURL != "https://docs.example.com" || !restored.CredentialInjection {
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

	// Internal sites endpoint for Module 1 (Row 7, no login required)
	w = doJSON(r, http.MethodGet, "/api/internal/sites", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("internal sites expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var internalResp models.InternalSitesResponse
	_ = json.Unmarshal(w.Body.Bytes(), &internalResp)
	if internalResp.Version == "" || len(internalResp.Sites) < 2 {
		t.Fatalf("unexpected internal sites response: %+v", internalResp)
	}

	w = doJSON(r, http.MethodDelete, "/api/sites/site_docs", adminToken, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("delete site expected 200, got %d", w.Code)
	}
	w = doJSON(r, http.MethodGet, "/api/sites/site_docs", adminToken, "", nil)
	assertErrorJSON(t, w, http.StatusNotFound)
}

func TestScriptVersioningRollbackAndModule1Module2(t *testing.T) {
	r, adminToken, _ := setupTestRouter(t)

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

	w = doJSON(r, http.MethodPut, "/api/sites/site_google/scripts/modify_google.py", adminToken, "", map[string]string{
		"content": "def handle(request, response):\n    return 'v2'\n",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("put v2 expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	// Module 1 path (Row 8): /api/internal/sites/{site_id}/scripts/{script_name} returns plain content
	w = doJSON(r, http.MethodGet, "/api/internal/sites/site_google/scripts/modify_google.py", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("module1 script fetch expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var cb models.ContractBScriptResponse
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	if cb.Version != 2 || cb.Content != "def handle(request, response):\n    return 'v2'\n" {
		t.Fatalf("unexpected module1 script response: %+v", cb)
	}

	// Rollback to v1 -> creates v3 with v1 content
	w = doJSON(r, http.MethodPost, "/api/sites/site_google/scripts/modify_google.py/rollback", adminToken, "", map[string]int{"version": 1})
	if w.Code != http.StatusOK {
		t.Fatalf("rollback expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	// Contract B returns v3 with both content and content_base64
	w = doJSON(r, http.MethodGet, "/contract-b/scripts/site_google/modify_google.py", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("contract-b script after rollback expected 200, got %d", w.Code)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	decoded, _ := base64.StdEncoding.DecodeString(cb.ContentBase64)
	if cb.Version != 3 || cb.Content != "def handle(request, response):\n    return 'v1-tieng-viet'\n" || string(decoded) != cb.Content {
		t.Fatalf("expected v3 carrying v1 content, got version=%d content=%q", cb.Version, cb.Content)
	}

	w = doJSON(r, http.MethodGet, "/api/internal/sites/site_google/scripts/missing.py", "", "", nil)
	assertErrorJSON(t, w, http.StatusNotFound)
}

func TestCredentialsPushAndModule5Rules(t *testing.T) {
	synced := make(chan models.Module2CredentialPayload, 2)
	mockM2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p models.Module2CredentialPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		synced <- p
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":""}`))
	}))
	defer mockM2.Close()

	r, adminToken, _ := setupTestRouter(t, func(cfg *config.AppConfig) {
		cfg.Module2CredentialURL = mockM2.URL
	})

	// Missing pair -> 404
	w := doJSON(r, http.MethodGet, "/api/internal/credentials/site_google/user_001", "", "", nil)
	assertErrorJSON(t, w, http.StatusNotFound)

	// Register basic_auth via Module 2 style payload -> pushes to Module 2 (Row 4)
	w = doJSON(r, http.MethodPost, "/api/credentials", adminToken, "", map[string]string{
		"site_id":   "site_google",
		"user_id":   "user_001",
		"cred_type": "basic_auth",
		"username":  "bob_remote",
		"password":  "remote_pass",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("register basic_auth expected 201, got %d body=%s", w.Code, w.Body.String())
	}

	select {
	case p := <-synced:
		if p.CredType != "basic_auth" || p.Username != "bob_remote" || p.Password != "remote_pass" {
			t.Fatalf("unexpected Module 2 register push payload: %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Module 2 credential sync push")
	}

	// Re-register same (site_id, user_id) as api_key -> updates existing record (Testcase #11)
	w = doJSON(r, http.MethodPost, "/api/internal/credentials", "", "", map[string]string{
		"site_id": "site_google",
		"user_id": "user_001",
		"type":    "API key",
		"value":   "sk-secret-updated",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("re-register credential expected 200 update, got %d body=%s", w.Code, w.Body.String())
	}

	w = doJSON(r, http.MethodGet, "/api/internal/credentials/site_google/user_001", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get internal credential expected 200, got %d", w.Code)
	}
	var credResp struct {
		Type        string                            `json:"type"`
		Value       string                            `json:"value"`
		Credentials []models.Module2CredentialPayload `json:"credentials"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &credResp)
	if credResp.Type != "api_key" || credResp.Value != "sk-secret-updated" || len(credResp.Credentials) != 1 || credResp.Credentials[0].APIKey != "sk-secret-updated" {
		t.Fatalf("unexpected internal credential response: %+v", credResp)
	}

	// Module 5 GET /api/internal/rules (Row 14 + m5_quota main.go limit_bytes check)
	w = doJSON(r, http.MethodGet, "/api/internal/rules", "", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("internal rules expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var rulesResp models.TrafficRulesResponse
	_ = json.Unmarshal(w.Body.Bytes(), &rulesResp)
	if len(rulesResp.RateLimits) == 0 || len(rulesResp.RateLimits[0].Limits) == 0 || len(rulesResp.QuotaLimits) == 0 || rulesResp.QuotaLimits[0].LimitBytes <= 0 {
		t.Fatalf("unexpected Module 5 rules response: %+v", rulesResp)
	}

	// Optional X-API-Key enforcement when REQUIRE_INTERNAL_API_KEY=true
	rStrict, _, _ := setupTestRouter(t, func(cfg *config.AppConfig) {
		cfg.RequireInternalAPIKey = true
	})
	w = doJSON(rStrict, http.MethodGet, "/api/internal/sites", "", "", nil)
	assertErrorJSON(t, w, http.StatusUnauthorized)
	w = doJSON(rStrict, http.MethodGet, "/api/internal/sites", "", "internal-test-key", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("strict internal sites with key expected 200, got %d", w.Code)
	}
}
