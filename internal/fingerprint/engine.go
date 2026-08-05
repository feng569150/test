package fingerprint

import (
	"regexp"
	"sync/atomic"

	"github.com/example/banner-fingerprint/internal/model"
)

// Engine performs fingerprint recognition. It is safe for concurrent use.
type Engine struct {
	healthy atomic.Bool
}

// NewEngine creates a ready engine. The active ruleset must already be loaded
// via LoadRules before recognition can succeed.
func NewEngine() *Engine {
	e := &Engine{}
	e.healthy.Store(false)
	return e
}

// MarkReady flips the engine into a ready state once rules are loaded.
func (e *Engine) MarkReady() {
	e.healthy.Store(true)
}

// Ready reports whether the engine has loaded rules and is ready to serve traffic.
func (e *Engine) Ready() bool {
	return e.healthy.Load()
}

// RulesLoaded returns the number of compiled product rules in the active ruleset.
func (e *Engine) RulesLoaded() int {
	rs := LoadActive()
	if rs == nil {
		return 0
	}
	return rs.total
}

// Identify recognizes a single scan item. It never panics: any internal error
// degrades gracefully to an "unknown" result.
func (e *Engine) Identify(in model.ScanItem) model.FingerprintResult {
	res := model.FingerprintResult{
		IP:         in.IP,
		Port:       in.Port,
		Protocol:   "unknown",
		Confidence: 0,
	}
	rs := LoadActive()
	if rs == nil {
		return res
	}

	// 1) Find candidate protocols by port.
	candidates := rs.byPort[in.Port]
	banner := in.Banner

	// 2) If no port-based candidates, fall back to scanning every protocol's bannerTrigger.
	protocols := make([]*compiledProtocolDef, 0, len(candidates))
	if len(candidates) == 0 {
		for _, p := range rs.protocols {
			if p.bannerTrigger != nil && p.bannerTrigger.MatchString(banner) {
				protocols = append(protocols, p)
			}
		}
	} else {
		// Filter by bannerTrigger if present.
		for _, p := range candidates {
			if p.bannerTrigger == nil || p.bannerTrigger.MatchString(banner) {
				protocols = append(protocols, p)
			}
		}
	}

	if len(protocols) == 0 {
		return res
	}

	// 3) Try each candidate protocol's product rules in declaration order.
	//    First match wins; we keep the highest-confidence match across protocols.
	var (
		bestProduct  string
		bestVersion  string
		bestOSHint   string
		bestProtocol string
		bestConf     float64
	)

	for _, p := range protocols {
		for _, r := range p.rules {
			m := r.match.FindStringSubmatchIndex(banner)
			if m == nil {
				continue
			}
			version := extractVersion(banner, m, r)
			osHint := extractOSHint(banner, r)
			if r.confidence > bestConf {
				bestProduct = r.raw.Product
				bestVersion = version
				bestOSHint = osHint
				bestProtocol = p.raw.Name
				bestConf = r.confidence
			}
		}
	}

	if bestConf == 0 {
		return res
	}
	res.Protocol = bestProtocol
	res.Product = bestProduct
	res.Version = bestVersion
	res.OSHint = bestOSHint
	res.Confidence = bestConf
	return res
}

func extractVersion(banner string, m []int, r compiledProductRule) string {
	// 1) explicit version_re with named group "ver"
	if r.versionRE != nil {
		if vm := r.versionRE.FindStringSubmatch(banner); vm != nil {
			for i, name := range r.versionRE.SubexpNames() {
				if name == "ver" && i < len(vm) {
					return vm[i]
				}
			}
		}
	}
	// 2) fallback: look up named "ver" in the main match
	if r.match != nil {
		if vm := r.match.FindStringSubmatch(banner); vm != nil {
			for i, name := range r.match.SubexpNames() {
				if name == "ver" && i < len(vm) {
					return vm[i]
				}
			}
		}
	}
	// 3) literal version override
	if r.raw.Version != "" {
		return r.raw.Version
	}
	return ""
}

func extractOSHint(banner string, r compiledProductRule) string {
	for i, re := range r.osHintRegexes {
		if re.MatchString(banner) {
			return r.osHintHints[i]
		}
	}
	return ""
}

// IdentifyBatch recognizes a batch of items in parallel with a bounded worker pool.
func (e *Engine) IdentifyBatch(items []model.ScanItem, workers int) []model.FingerprintResult {
	out := make([]model.FingerprintResult, len(items))
	if workers <= 0 {
		workers = 4
	}
	if workers > len(items) {
		workers = len(items)
	}
	jobs := make(chan int, len(items))
	for i := range items {
		jobs <- i
	}
	close(jobs)
	done := make(chan struct{}, workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for idx := range jobs {
				func() {
					defer func() {
						// safety net: never let a panic kill the request
						if r := recover(); r != nil {
							out[idx] = model.FingerprintResult{
								IP:       items[idx].IP,
								Port:     items[idx].Port,
								Protocol: "unknown",
							}
						}
					}()
					out[idx] = e.Identify(items[idx])
				}()
			}
		}()
	}
	for w := 0; w < workers; w++ {
		<-done
	}
	return out
}

// compile-time check that *regexp.Regexp is referenced even when not used directly
var _ = regexp.MustCompile
