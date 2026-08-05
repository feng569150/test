package model

// ScanItem represents one raw probe record coming from the client.
type ScanItem struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Banner string `json:"banner"`
}

// FingerprintRequest is the body of POST /fingerprint.
type FingerprintRequest struct {
	Items []ScanItem `json:"items"`
}

// FingerprintResult is one identified record returned in the response.
type FingerprintResult struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Protocol   string  `json:"protocol"`
	Product    string  `json:"product"`
	Version    string  `json:"version"`
	OSHint     string  `json:"os_hint"`
	Confidence float64 `json:"confidence"`
}

// FingerprintResponse is the body returned by POST /fingerprint.
type FingerprintResponse struct {
	Count   int                 `json:"count"`
	Results []FingerprintResult `json:"results"`
}

// HealthResponse is the body returned by GET /health.
type HealthResponse struct {
	Status       string `json:"status"`
	Ready        bool   `json:"ready"`
	RulesLoaded  int    `json:"rules_loaded"`
	UptimeSeconds int64 `json:"uptime_seconds"`
}

// ErrorResponse is the canonical error body.
type ErrorResponse struct {
	Error string `json:"error"`
}
