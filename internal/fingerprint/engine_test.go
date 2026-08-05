package fingerprint

import (
	"strings"
	"testing"

	"github.com/example/banner-fingerprint/internal/model"
)

// loadTestRules is a small, self-contained ruleset used by engine tests so we
// don't depend on a particular YAML file on disk.
const testRulesYAML = `
protocols:
  - name: SSH
    ports: [22]
    banner_trigger: "^SSH-2\\.0-"
    rules:
      - match: "(?i)OpenSSH[\\s_/\\-](?P<ver>\\S+)"
        product: "OpenSSH"
        os_hint:
          - match: "(?i)Ubuntu"
            hint: "Ubuntu"
        confidence: 0.95
  - name: HTTP
    ports: [80, 8080]
    rules:
      - match: "(?im)^Server:\\s*nginx/(?P<ver>\\S+)"
        product: "nginx"
        confidence: 0.9
      - match: "(?i)Jetty\\((?P<ver>[^)]+)\\)"
        product: "Jetty"
        confidence: 0.85
  - name: MySQL
    ports: [3306]
    rules:
      - match: "(?P<ver>\\d+\\.\\d+\\.\\d+)"
        product: "MySQL"
        confidence: 0.9
  - name: Redis
    ports: [6379]
    rules:
      - match: "^-ERR"
        product: "Redis"
        version: ""
        confidence: 0.7
  - name: FTP
    ports: [21]
    banner_trigger: "^220[\\s\\-]"
    rules:
      - match: "(?i)ProFTPD[\\s\\(]?(?P<ver>[\\d\\.]+[a-z]?)"
        product: "ProFTPD"
        confidence: 0.9
`

func TestEngine_Identify(t *testing.T) {
	// Load rules via the public loader (uses gopkg.in/yaml.v3 directly).
	rs, err := LoadRulesFromBytes([]byte(testRulesYAML))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	_ = rs
	eng := NewEngine()
	eng.MarkReady()

	cases := []struct {
		name     string
		in       model.ScanItem
		wantProto string
		wantProd  string
		wantVer   string
		wantOS    string
		wantConf  float64
	}{
		{
			name:     "ssh openssh ubuntu",
			in:       model.ScanItem{IP: "1.2.3.4", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"},
			wantProto: "SSH", wantProd: "OpenSSH", wantVer: "8.9p1", wantOS: "Ubuntu", wantConf: 0.95,
		},
		{
			name:     "http nginx",
			in:       model.ScanItem{IP: "1.2.3.5", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"},
			wantProto: "HTTP", wantProd: "nginx", wantVer: "1.24.0", wantConf: 0.9,
		},
		{
			name:     "http jetty",
			in:       model.ScanItem{IP: "1.2.3.10", Port: 8080, Banner: "HTTP/1.1 200 OK\r\nServer: Jetty(9.4.51.v20230217)\r\n"},
			wantProto: "HTTP", wantProd: "Jetty", wantVer: "9.4.51.v20230217", wantConf: 0.85,
		},
		{
			name:     "mysql version",
			in:       model.ScanItem{IP: "1.2.3.7", Port: 3306, Banner: "8.0.32-greeting"},
			wantProto: "MySQL", wantProd: "MySQL", wantVer: "8.0.32", wantConf: 0.9,
		},
		{
			name:     "redis err",
			in:       model.ScanItem{IP: "1.2.3.8", Port: 6379, Banner: "-ERR unknown command"},
			wantProto: "Redis", wantProd: "Redis", wantVer: "", wantConf: 0.7,
		},
		{
			name:     "ftp proftpd",
			in:       model.ScanItem{IP: "1.2.3.9", Port: 21, Banner: "220 ProFTPD 1.3.7a Server ready\r\n"},
			wantProto: "FTP", wantProd: "ProFTPD", wantVer: "1.3.7a", wantConf: 0.9,
		},
		{
			name:     "unknown port unknown",
			in:       model.ScanItem{IP: "9.9.9.9", Port: 12345, Banner: "garbage"},
			wantProto: "unknown", wantConf: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := eng.Identify(tc.in)
			if got.Protocol != tc.wantProto {
				t.Errorf("protocol: want %q got %q", tc.wantProto, got.Protocol)
			}
			if got.Product != tc.wantProd {
				t.Errorf("product: want %q got %q", tc.wantProd, got.Product)
			}
			if got.Version != tc.wantVer {
				t.Errorf("version: want %q got %q", tc.wantVer, got.Version)
			}
			if got.OSHint != tc.wantOS {
				t.Errorf("os_hint: want %q got %q", tc.wantOS, got.OSHint)
			}
			if got.Confidence != tc.wantConf {
				t.Errorf("confidence: want %v got %v", tc.wantConf, got.Confidence)
			}
		})
	}
}

func TestEngine_NeverPanics(t *testing.T) {
	_ = LoadRulesFromBytes
	eng := NewEngine()
	eng.MarkReady()

	weird := []model.ScanItem{
		{IP: "", Port: 0, Banner: ""},
		{IP: "::1", Port: 65535, Banner: "\x00\xff\xfe\xfd\xfc"},
		{IP: "1.1.1.1", Port: -1, Banner: strings.Repeat("A", 4096)},
	}
	out := eng.IdentifyBatch(weird, 4)
	if len(out) != len(weird) {
		t.Fatalf("expected %d results, got %d", len(weird), len(out))
	}
}
