package api

import (
	"database/sql"
	"log"
	"net/http"

	"goproject/internal/db"
	"goproject/internal/fingerprint"
	"goproject/internal/model"

	"github.com/gin-gonic/gin"
)

type Server struct {
	engine *fingerprint.Engine
	db     *sql.DB
}

func NewServer(engine *fingerprint.Engine, database *sql.DB) *Server {
	return &Server{engine: engine, db: database}
}

func (s *Server) SetupRouter() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), gin.Logger())

	r.POST("/fingerprint", s.handleFingerprint)
	r.GET("/health", s.handleHealth)
	return r
}

// POST /fingerprint
func (s *Server) handleFingerprint(c *gin.Context) {
	var req fingerprintRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request: " + err.Error()})
		return
	}
	if len(req.Items) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "items is empty"})
		return
	}
	if req.TaskName == "" {
		req.TaskName = "default"
	}

	results := s.engine.IdentifyBatch(req.Items)

	// 异步存储到数据库（不阻塞响应）
	if s.db != nil {
		taskID := req.TaskName
		go func() {
			records := make([]map[string]interface{}, len(req.Items))
			for i, item := range req.Items {
				records[i] = map[string]interface{}{
					"ip": item.IP, "port": item.Port, "banner": item.Banner,
					"protocol": results[i].Protocol, "product": results[i].Product,
					"version": results[i].Version, "os_hint": results[i].OSHint,
					"confidence": results[i].Confidence,
				}
			}
			if err := db.SaveResults(s.db, taskID, records); err != nil {
				log.Printf("db save error: %v", err)
			}
		}()
	}

	c.JSON(http.StatusOK, fingerprintResponse{
		TaskID:   0,
		TaskName: req.TaskName,
		Total:    len(results),
		Results:  results,
	})
}

// GET /health
func (s *Server) handleHealth(c *gin.Context) {
	dbStatus := "disconnected"
	if s.db != nil {
		if err := s.db.Ping(); err == nil {
			dbStatus = "connected"
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"status":       "ok",
		"rules_loaded": s.engine.RulesCount(),
		"db":           dbStatus,
	})
}

type fingerprintRequest struct {
	TaskName string          `json:"task_name"`
	Items    []model.ScanItem `json:"items"`
}

type fingerprintResponse struct {
	TaskID   uint           `json:"task_id"`
	TaskName string         `json:"task_name"`
	Total    int            `json:"total"`
	Results  []model.Result `json:"results"`
}
