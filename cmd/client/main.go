package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/example/banner-fingerprint/internal/config"
	"github.com/example/banner-fingerprint/internal/model"
)

func main() {
	var (
		serverURL = flag.String("server", "", "server base URL (overrides FP_SERVER_URL)")
		input     = flag.String("input", "", "input JSON file (overrides FP_INPUT_FILE)")
		timeout   = flag.Duration("timeout", 30*time.Second, "request timeout")
		retries   = flag.Int("retries", 5, "retries on connection failure")
		interval  = flag.Duration("interval", 2*time.Second, "retry interval")
	)
	flag.Parse()

	cfg := config.LoadClientConfig()
	if *serverURL == "" {
		*serverURL = cfg.ServerURL
	}
	if *input == "" {
		*input = cfg.InputFile
	}
	if *serverURL == "" || *input == "" {
		log.Fatal("server URL and input file are required")
	}

	abs, _ := filepath.Abs(*input)
	log.Printf("client: input=%s server=%s", abs, *serverURL)

	raw, err := os.ReadFile(*input)
	if err != nil {
		log.Fatalf("read input: %v", err)
	}

	// Validate input is well-formed JSON with items array; we don't need to
	// inspect every field — the server will validate.
	var probe struct {
		Items []model.ScanItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		log.Fatalf("parse input json: %v", err)
	}
	if len(probe.Items) == 0 {
		log.Fatal("input has no items")
	}
	log.Printf("client: %d items loaded", len(probe.Items))

	var resp *http.Response
	var lastErr error
	for i := 0; i < *retries; i++ {
		req, err := http.NewRequest(http.MethodPost,
			*serverURL+"/fingerprint", bytes.NewReader(raw))
		if err != nil {
			log.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")

		client := &http.Client{Timeout: *timeout}
		resp, lastErr = client.Do(req)
		if lastErr == nil && resp.StatusCode < 500 {
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
		log.Printf("client: attempt %d/%d failed: %v", i+1, *retries, lastErr)
		time.Sleep(*interval)
	}
	if resp == nil {
		log.Fatalf("client: all retries exhausted: %v", lastErr)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("client: server returned %d: %s", resp.StatusCode, string(body))
	}

	var out model.FingerprintResponse
	if err := json.Unmarshal(body, &out); err != nil {
		log.Fatalf("client: parse response: %v", err)
	}

	printResults(out.Results)
}

func printResults(results []model.FingerprintResult) {
	// Stable sort: by port, then IP.
	sort.Slice(results, func(i, j int) bool {
		if results[i].Port != results[j].Port {
			return results[i].Port < results[j].Port
		}
		return results[i].IP < results[j].IP
	})

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tPORT\tPROTOCOL\tPRODUCT\tVERSION\tOS_HINT\tCONFIDENCE")
	fmt.Fprintln(w, "----\t----\t--------\t-------\t-------\t-------\t----------")
	for _, r := range results {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%.2f\n",
			r.IP, r.Port, r.Protocol, r.Product, r.Version, r.OSHint, r.Confidence)
	}
	w.Flush()

	// Brief summary.
	known, unknown := 0, 0
	for _, r := range results {
		if r.Protocol == "unknown" || r.Confidence == 0 {
			unknown++
		} else {
			known++
		}
	}
	fmt.Printf("\nsummary: total=%d identified=%d unknown=%d\n",
		len(results), known, unknown)
}
