package server

import (
	"database/sql"

	"m3_web_backend/internal/config"
	"m3_web_backend/internal/handlers"
	"m3_web_backend/internal/middleware"
	"m3_web_backend/internal/ws"

	"github.com/gin-gonic/gin"
)

// NewRouter constructs the Gin engine with all Web UI, Auth/RBAC, Contract B, and internal module routes.
func NewRouter(conn *sql.DB, cfg config.AppConfig, hub *ws.Hub) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery(), middleware.CORS(cfg.AllowedOrigins))

	healthH := &handlers.HealthHandler{DB: conn}
	authH := &handlers.AuthHandler{DB: conn, Cfg: cfg}
	userH := &handlers.UserHandler{DB: conn}
	siteH := &handlers.SiteHandler{DB: conn, ScriptsDir: cfg.ScriptsDir}
	scriptH := &handlers.ScriptHandler{DB: conn, ScriptsDir: cfg.ScriptsDir}
	credH := &handlers.CredentialHandler{
		DB:                   conn,
		Module2CredentialURL: cfg.Module2CredentialURL,
		Module2APIKey:        cfg.Module2APIKey,
	}
	trafficH := &handlers.TrafficHandler{DB: conn, Hub: hub}
	srH := &handlers.SensitiveRouteHandler{DB: conn}
	trH := &handlers.TrafficRuleHandler{DB: conn}
	contractH := &handlers.ContractBHandler{DB: conn}

	// Public health and authentication endpoints (including Module 1's GET /api/auth/verify?site_id=...).
	r.GET("/health", healthH.Health)
	r.POST("/api/auth/login", authH.Login)
	r.POST("/api/auth/logout", authH.Logout)
	r.GET("/api/auth/verify", authH.Verify)
	r.POST("/api/v1/auth/login", authH.Login)
	r.GET("/api/v1/auth/verify", authH.Verify)
	r.GET("/api/v1/auth/check-access", authH.CheckAccess)

	// WebSocket endpoint for Live Traffic Inspector.
	if hub != nil {
		r.GET("/ws/traffic", hub.HandleWS)
	}

	// Internal / Contract B routes on proxy_system (blocked externally by nginx).
	registerInternal := func(group *gin.RouterGroup) {
		group.GET("/sites", contractH.GetConfig)
		group.GET("/config", contractH.GetConfig)
		group.GET("/sites/:site_id/scripts/:script_name", contractH.GetScript)
		group.GET("/scripts/:site_id/:script_name", contractH.GetScript)
		group.GET("/credentials", credH.ListInternal)
		group.GET("/credentials/:site_id/:user_id", credH.GetBySiteAndUser)
		group.POST("/credentials", credH.Upsert)
		group.PUT("/credentials", credH.Upsert)
		group.GET("/sensitive-routes", srH.List)
		group.GET("/rules", trH.Get)
		group.GET("/traffic-rules", trH.Get)
		group.POST("/traffic-events", trafficH.Ingest)
	}

	internalKey := middleware.RequireInternalAPIKey(cfg.RequireInternalAPIKey, cfg.InternalAPIKey)
	contractGroup := r.Group("/contract-b", internalKey)
	registerInternal(contractGroup)

	apiInternalGroup := r.Group("/api/internal", internalKey)
	registerInternal(apiInternalGroup)

	r.GET("/rules.json", internalKey, trH.Get)
	r.POST("/api/traffic-events", internalKey, trafficH.Ingest)

	// Authenticated Web UI API endpoints.
	apiAuth := r.Group("/api", middleware.RequireAuth(cfg.JWTSecret, cfg.CookieName))
	{
		apiAuth.GET("/auth/me", authH.Me)

		// Read access for both user and admin roles.
		apiAuth.GET("/sites", siteH.List)
		apiAuth.GET("/sites/:site_id", siteH.Get)
		apiAuth.GET("/sites/:site_id/versions", siteH.ListVersions)
		apiAuth.GET("/sites/:site_id/scripts", scriptH.List)
		apiAuth.GET("/sites/:site_id/scripts/:script_name", scriptH.Get)
		apiAuth.GET("/sites/:site_id/scripts/:script_name/versions", scriptH.Versions)
		apiAuth.GET("/traffic-events", trafficH.List)
		apiAuth.GET("/traffic-events/:event_id", trafficH.Get)

		// Admin-only management routes.
		admin := apiAuth.Group("", middleware.RequireRole("admin"))
		{
			admin.POST("/sites", siteH.Create)
			admin.PUT("/sites/:site_id", siteH.Update)
			admin.DELETE("/sites/:site_id", siteH.Delete)
			admin.POST("/sites/:site_id/rollback", siteH.Rollback)

			admin.POST("/sites/:site_id/scripts", scriptH.Create)
			admin.PUT("/sites/:site_id/scripts/:script_name", scriptH.Update)
			admin.DELETE("/sites/:site_id/scripts/:script_name", scriptH.Delete)
			admin.POST("/sites/:site_id/scripts/:script_name/rollback", scriptH.Rollback)

			admin.GET("/users", userH.List)
			admin.POST("/users", userH.Create)
			admin.PUT("/users/:user_id", userH.Update)
			admin.DELETE("/users/:user_id", userH.Delete)
			admin.PUT("/roles/:role_name/permissions", userH.SetRolePermission)

			admin.GET("/credentials", credH.List)
			admin.POST("/credentials", credH.Upsert)
			admin.PUT("/credentials", credH.Upsert)
			admin.DELETE("/credentials/:credential_id", credH.Delete)

			admin.GET("/sensitive-routes", srH.List)
			admin.POST("/sensitive-routes", srH.Create)
			admin.DELETE("/sensitive-routes/:route_id", srH.Delete)

			admin.GET("/traffic-rules", trH.Get)
			admin.PUT("/traffic-rules", trH.Update)
		}
	}

	return r
}
