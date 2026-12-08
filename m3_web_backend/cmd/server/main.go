package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"m3_web_backend/internal/config"
	"m3_web_backend/internal/db"
	"m3_web_backend/internal/server"
	"m3_web_backend/internal/ws"

	"github.com/gin-gonic/gin"
)

func main() {
	configPath := flag.String("config", "./config/app.yaml", "path to YAML config file")
	healthcheck := flag.Bool("healthcheck", false, "run HTTP healthcheck against local server and exit")
	flag.Parse()

	cfg := config.Load(*configPath)

	if *healthcheck {
		os.Exit(runHealthcheck(cfg.Port))
	}

	if len(cfg.JWTSecret) < 32 {
		log.Fatal("JWT_SECRET must be configured with at least 32 characters")
	}

	if err := setupLogging(cfg.LogFile); err != nil {
		log.Printf("warning: file logging disabled (%v)", err)
	}

	if err := os.MkdirAll(cfg.ScriptsDir, 0o755); err != nil {
		log.Fatalf("create scripts dir: %v", err)
	}

	conn, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer conn.Close()

	if cfg.SeedDemoData {
		if err := db.Seed(conn); err != nil {
			log.Fatalf("seed database: %v", err)
		}
	}

	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	hub := ws.NewHub()
	router := server.NewRouter(conn, cfg, hub)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("m3_web_backend listening on :%s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}

func runHealthcheck(port string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func setupLogging(logPath string) error {
	if logPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	mw := io.MultiWriter(os.Stdout, f)
	log.SetOutput(mw)
	gin.DefaultWriter = mw
	gin.DefaultErrorWriter = mw
	return nil
}
