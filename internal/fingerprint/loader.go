package fingerprint

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// LoadRules reads and validates a YAML rule set from disk.
func LoadRules(path string) (*RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	return LoadRulesFromBytes(data)
}

// LoadRulesFromBytes parses a YAML rule set from raw bytes. Mainly used by tests.
func LoadRulesFromBytes(data []byte) (*RuleSet, error) {
	rs := &RuleSet{}
	if err := yaml.Unmarshal(data, rs); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if err := validate(rs); err != nil {
		return nil, fmt.Errorf("invalid rules: %w", err)
	}
	if err := rs.compile(); err != nil {
		return nil, fmt.Errorf("compile rules: %w", err)
	}
	return rs, nil
}

func validate(rs *RuleSet) error {
	if rs == nil || len(rs.Protocols) == 0 {
		return fmt.Errorf("no protocols defined")
	}
	names := make(map[string]struct{}, len(rs.Protocols))
	for i, p := range rs.Protocols {
		if p.Name == "" {
			return fmt.Errorf("protocol[%d]: name required", i)
		}
		if _, dup := names[p.Name]; dup {
			return fmt.Errorf("protocol %q: duplicate", p.Name)
		}
		names[p.Name] = struct{}{}
		if len(p.Rules) == 0 {
			return fmt.Errorf("protocol %q: no rules", p.Name)
		}
	}
	return nil
}
