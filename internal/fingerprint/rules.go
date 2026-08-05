package fingerprint

// OSHintRule describes a single optional OS hint pattern attached to a product rule.
type OSHintRule struct {
	Match string `yaml:"match"`
	Hint  string `yaml:"hint"`
}

// ProductRule describes how to identify a product/version from a banner.
type ProductRule struct {
	Match      string     `yaml:"match"`     // regex string applied to the banner
	Product    string     `yaml:"product"`   // product name when matched
	Version    string     `yaml:"version"`   // optional literal override for the version field
	VersionRE  string     `yaml:"version_re"`// optional regex with named group "ver" to extract version
	OSHints    []OSHintRule `yaml:"os_hint,omitempty"`
	Confidence float64    `yaml:"confidence"`
}

// ProtocolDef groups a set of product rules under a protocol family.
type ProtocolDef struct {
	Name          string        `yaml:"name"`
	Ports         []int         `yaml:"ports"`
	BannerTrigger string        `yaml:"banner_trigger"` // optional regex: if set, banner must match to enter this protocol
	Rules         []ProductRule `yaml:"rules"`
}

// RuleSet is the top-level YAML structure.
type RuleSet struct {
	Protocols []ProtocolDef `yaml:"protocols"`
}

// TotalRules returns the total number of product rules across all protocols.
func (r *RuleSet) TotalRules() int {
	n := 0
	for _, p := range r.Protocols {
		n += len(p.Rules)
	}
	return n
}
