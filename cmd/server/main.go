package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/example/banner-fingerprint/internal/config"
	"github.com/example/banner-fingerprint/internal/fingerprint"
	"github.com/example/banner-fingerprint/internal/server"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "run a one-shot health probe and exit (used by Docker HEALTHCHECK)")
	flag.Parse()

	cfg, err := config.LoadServerConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if *healthcheck {
		runHealthcheck(cfg)
		return
	}

	log.Printf("server: loading rules from %s", cfg.RulesPath)
	rs, err := fingerprint.LoadRules(cfg.RulesPath)
	if err != nil {
		log.Fatalf("load rules: %v", err)
	}
	log.Printf("server: %d protocols, %d total rules loaded",
		len(rs.Protocols), rs.TotalRules())

	engine := fingerprint.NewEngine()
	engine.MarkReady()

	srv := server.New(cfg, engine)
	ctx, cancel := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := srv.ListenAndServe(ctx); err != nil {
		log.Printf("server: stopped: %v", err)
		os.Exit(1)
	}
	log.Print("server: graceful shutdown complete")
}

// runHealthcheck probes the local server's /health endpoint.
// It exists so the distroless image (no shell, no curl) can still report health
// to Docker: the healthcheck is just `CMD ["/server", "--healthcheck"]`.
func runHealthcheck(cfg *config.ServerConfig) {
	// Derive localhost address from the listen config.
	addr := "127.0.0.1" + cfg.Listen
	if cfg.Listen == "" {
		addr = "127.0.0.1:8080"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				os.Exit(0)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "healthcheck: server not ready")
	os.Exit(1)
}
