package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// RequireInternalAPIKey optionally enforces X-API-Key when enabled (disabled by default on proxy_system per integration sheet).
func RequireInternalAPIKey(enabled bool, expectedKey string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !enabled || strings.TrimSpace(expectedKey) == "" {
			c.Next()
			return
		}
		provided := strings.TrimSpace(c.GetHeader("X-API-Key"))
		if provided == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing X-API-Key header"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedKey)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid X-API-Key"})
			return
		}
		c.Next()
	}
}
