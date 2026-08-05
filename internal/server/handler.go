package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/example/banner-fingerprint/internal/config"
	"github.com/example/banner-fingerprint/internal/fingerprint"
	"github.com/example/banner-fingerprint/internal/model"
)

// Server bundles dependencies for the HTTP service.
type Server struct {
	cfg    *config.ServerConfig
	engine *fingerprint.Engine
	boot   time.Time
}

// New constructs a Server. The engine is expected to be ready by the time Listen is called.
func New(cfg *config.ServerConfig, engine *fingerprint.Engine) *Server {
	return &Server{
		cfg:    cfg,
		engine: engine,
		boot:   time.Now(),
	}
}

// Routes registers HTTP handlers on the given mux.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /fingerprint", s.handleFingerprint)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /", s.handleRoot) // informational
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"service": "banner-fingerprint",
		"docs":    "/fingerprint (POST), /health (GET)",
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	resp := model.HealthResponse{
		Status:        "ok",
		Ready:         s.engine.Ready(),
		RulesLoaded:   s.engine.RulesLoaded(),
		UptimeSeconds: int64(time.Since(s.boot).Seconds()),
	}
	status := http.StatusOK
	if !resp.Ready {
		resp.Status = "starting"
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleFingerprint(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Ready() {
		writeError(w, http.StatusServiceUnavailable, "engine not ready")
		return
	}

	// Enforce body size limit.
	maxBytes := int64(s.cfg.MaxBodyMiB) * 1024 * 1024
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	defer r.Body.Close()

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req model.FingerprintRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("request body exceeds %d MiB", s.cfg.MaxBodyMiB))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if len(req.Items) == 0 {
		writeError(w, http.StatusBadRequest, "items must be non-empty")
		return
	}
	if len(req.Items) > s.cfg.MaxBatch {
		writeError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("batch size %d exceeds limit %d", len(req.Items), s.cfg.MaxBatch))
		return
	}

	results := s.engine.IdentifyBatch(req.Items, defaultWorkers(len(req.Items)))
	writeJSON(w, http.StatusOK, model.FingerprintResponse{
		Count:   len(results),
		Results: results,
	})
}

// ListenAndServe starts the HTTP server with sensible timeouts and blocks until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	mux := http.NewServeMux()
	s.Routes(mux)
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           withRequestLog(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("server: listening on %s", s.cfg.Listen)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func defaultWorkers(n int) int {
	if n < 4 {
		return n
	}
	if n > 32 {
		return 32
	}
	return n
}

func withRequestLog(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := &statusRecorder{ResponseWriter: w, status: 200}
		h.ServeHTTP(ww, r)
		log.Printf("http: %s %s -> %d (%s)",
			r.Method, r.URL.Path, ww.status,
			time.Since(start).Truncate(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, model.ErrorResponse{Error: msg})
}
