package config

import (
	"fmt"
	"os"
	"strconv"
)

// ServerConfig holds server runtime configuration loaded from environment variables.
type ServerConfig struct {
	Listen      string
	RulesPath   string
	MaxBatch    int
	MaxBodyMiB  int
}

// LoadServerConfig reads environment variables, applying sensible defaults.
func LoadServerConfig() (*ServerConfig, error) {
	cfg := &ServerConfig{
		Listen:     getEnv("FP_LISTEN", ":8080"),
		RulesPath:  getEnv("FP_RULES_PATH", "/etc/banner-fp/rules.yaml"),
		MaxBatch:   getEnvInt("FP_MAX_BATCH", 1000),
		MaxBodyMiB: getEnvInt("FP_MAX_BODY_MB", 4),
	}
	if cfg.MaxBatch <= 0 {
		return nil, fmt.Errorf("FP_MAX_BATCH must be > 0")
	}
	if cfg.MaxBodyMiB <= 0 {
		return nil, fmt.Errorf("FP_MAX_BODY_MB must be > 0")
	}
	return cfg, nil
}

// ClientConfig holds client runtime configuration.
type ClientConfig struct {
	ServerURL string
	InputFile string
}

// LoadClientConfig reads environment variables for the client.
func LoadClientConfig() *ClientConfig {
	return &ClientConfig{
		ServerURL: getEnv("FP_SERVER_URL", "http://server:8080"),
		InputFile: getEnv("FP_INPUT_FILE", "/data/sample.json"),
	}
}

func getEnv(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func getEnvInt(k string, def int) int {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
