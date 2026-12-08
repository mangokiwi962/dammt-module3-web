package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"m3_web_backend/internal/models"
	"m3_web_backend/internal/ws"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TrafficHandler ingests traffic events from Module 1, stores history, and streams live updates over WebSocket.
type TrafficHandler struct {
	DB  *sql.DB
	Hub *ws.Hub
}

func (h *TrafficHandler) Ingest(c *gin.Context) {
	var ev models.TrafficEvent
	if err := c.ShouldBindJSON(&ev); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid traffic event JSON"})
		return
	}
	if strings.TrimSpace(ev.SiteID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "site_id is required"})
		return
	}
	if strings.TrimSpace(ev.EventID) == "" {
		ev.EventID = "evt_" + uuid.NewString()[:12]
	}
	if strings.TrimSpace(ev.Timestamp) == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if strings.TrimSpace(ev.Status) == "" {
		ev.Status = "success"
	}

	reqBytes, _ := json.Marshal(ev.Request)
	var origBytes, modBytes []byte
	if ev.OriginalResponse != nil {
		origBytes, _ = json.Marshal(ev.OriginalResponse)
	}
	if ev.ModifiedResponse != nil {
		modBytes, _ = json.Marshal(ev.ModifiedResponse)
	}

	_, err := h.DB.Exec(
		`INSERT OR REPLACE INTO traffic_events (event_id, site_id, script_name, request_json, original_response_json, modified_response_json, status, timestamp)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.EventID, ev.SiteID, ev.ScriptName, string(reqBytes), string(origBytes), string(modBytes), ev.Status, ev.Timestamp,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store traffic event"})
		return
	}

	if h.Hub != nil {
		h.Hub.Broadcast(ev)
	}
	c.JSON(http.StatusCreated, ev)
}

func (h *TrafficHandler) List(c *gin.Context) {
	siteID := strings.TrimSpace(c.Query("site_id"))
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}

	var rows *sql.Rows
	var err error
	if siteID != "" {
		rows, err = h.DB.Query(
			`SELECT event_id, site_id, script_name, request_json, original_response_json, modified_response_json, status, timestamp
			 FROM traffic_events WHERE site_id = ? ORDER BY timestamp DESC LIMIT ?`,
			siteID, limit,
		)
	} else {
		rows, err = h.DB.Query(
			`SELECT event_id, site_id, script_name, request_json, original_response_json, modified_response_json, status, timestamp
			 FROM traffic_events ORDER BY timestamp DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to query traffic events"})
		return
	}
	defer rows.Close()

	list := make([]models.TrafficEvent, 0)
	for rows.Next() {
		ev, err := scanTrafficEvent(rows)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to scan traffic event"})
			return
		}
		list = append(list, ev)
	}
	c.JSON(http.StatusOK, list)
}

func (h *TrafficHandler) Get(c *gin.Context) {
	eventID := strings.TrimSpace(c.Param("event_id"))
	row := h.DB.QueryRow(
		`SELECT event_id, site_id, script_name, request_json, original_response_json, modified_response_json, status, timestamp
		 FROM traffic_events WHERE event_id = ?`,
		eventID,
	)
	ev, err := scanTrafficEvent(row)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "traffic event not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load traffic event"})
		return
	}
	c.JSON(http.StatusOK, ev)
}

func scanTrafficEvent(s siteScanner) (models.TrafficEvent, error) {
	var ev models.TrafficEvent
	var reqRaw, origRaw, modRaw string
	if err := s.Scan(&ev.EventID, &ev.SiteID, &ev.ScriptName, &reqRaw, &origRaw, &modRaw, &ev.Status, &ev.Timestamp); err != nil {
		return models.TrafficEvent{}, err
	}
	_ = json.Unmarshal([]byte(reqRaw), &ev.Request)
	if origRaw != "" {
		var orig models.TrafficResponse
		if err := json.Unmarshal([]byte(origRaw), &orig); err == nil {
			ev.OriginalResponse = &orig
		}
	}
	if modRaw != "" {
		var mod models.TrafficResponse
		if err := json.Unmarshal([]byte(modRaw), &mod); err == nil {
			ev.ModifiedResponse = &mod
		}
	}
	return ev, nil
}
