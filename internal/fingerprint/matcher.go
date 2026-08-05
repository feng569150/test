package fingerprint

import (
	"fmt"
	"regexp"
	"sync/atomic"
)

// compiledProductRule is the runtime form of ProductRule.
type compiledProductRule struct {
	raw           ProductRule
	match         *regexp.Regexp
	versionRE     *regexp.Regexp
	osHintRegexes []*regexp.Regexp
	osHintHints   []string
	confidence    float64
}

// compiledProtocolDef is the runtime form of ProtocolDef.
type compiledProtocolDef struct {
	raw           ProtocolDef
	ports         map[int]struct{}
	bannerTrigger *regexp.Regexp
	rules         []compiledProductRule
}

// compiledRuleSet is the in-memory form of RuleSet, with all regexes pre-compiled.
type compiledRuleSet struct {
	protocols []*compiledProtocolDef
	byPort    map[int][]*compiledProtocolDef
	total     int
}

// activeStore holds the currently-loaded compiled rule set.
var activeStore atomic.Pointer[compiledRuleSet]

// LoadActive returns a snapshot pointer to the currently active compiled ruleset.
func LoadActive() *compiledRuleSet {
	return activeStore.Load()
}

// compile converts a parsed RuleSet into a compiledRuleSet and stores it as active.
func (rs *RuleSet) compile() error {
	crs := &compiledRuleSet{
		byPort: make(map[int][]*compiledProtocolDef),
	}
	for _, p := range rs.Protocols {
		cp := &compiledProtocolDef{
			raw:    p,
			ports:  make(map[int]struct{}, len(p.Ports)),
			rules:  make([]compiledProductRule, 0, len(p.Rules)),
		}
		for _, port := range p.Ports {
			cp.ports[port] = struct{}{}
			crs.byPort[port] = append(crs.byPort[port], cp)
		}
		if p.BannerTrigger != "" {
			re, err := regexp.Compile(p.BannerTrigger)
			if err != nil {
				return fmt.Errorf("protocol %q: bad banner_trigger: %w", p.Name, err)
			}
			cp.bannerTrigger = re
		}
		for _, r := range p.Rules {
			if r.Match == "" {
				return fmt.Errorf("rule in %q: match required", p.Name)
			}
			re, err := regexp.Compile(r.Match)
			if err != nil {
				return fmt.Errorf("rule in %q: bad regex %q: %w", p.Name, r.Match, err)
			}
			cr := compiledProductRule{
				raw:        r,
				match:      re,
				confidence: r.Confidence,
			}
			if r.VersionRE != "" {
				vr, err := regexp.Compile(r.VersionRE)
				if err != nil {
					return fmt.Errorf("rule in %q: bad version_re: %w", p.Name, err)
				}
				cr.versionRE = vr
			}
			for _, h := range r.OSHints {
				hr, err := regexp.Compile(h.Match)
				if err != nil {
					return fmt.Errorf("rule in %q: bad os_hint regex: %w", p.Name, err)
				}
				cr.osHintRegexes = append(cr.osHintRegexes, hr)
				cr.osHintHints = append(cr.osHintHints, h.Hint)
			}
			cp.rules = append(cp.rules, cr)
			crs.total++
		}
		crs.protocols = append(crs.protocols, cp)
	}
	activeStore.Store(crs)
	return nil
}
