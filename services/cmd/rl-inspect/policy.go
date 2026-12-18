package main

import (
	"fmt"
	"sort"
	"strings"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/reversinglabs/rl-openshell/internal/filetype"
)

// Config is the per-policy-entry `config` object operators write under
// network_middlewares.<key>.config. OpenShell calls ValidateConfig with it on
// every policy write, so unknown keys are rejected here, not at runtime.
//
//	network_middlewares:
//	  rl-fast:
//	    middleware: rl-inspect-fast
//	    order: 10
//	    endpoints: { include: ["api.github.com", "*.slack.com"] }
//	    config:
//	      mode: enforce            # observe | enforce
//	      path: fast               # fast | deep
//	      on_lookup_error: allow   # allow | hold (fast path only)
//	      deny_types: [executable, script, pickle]
//	      allow_unknown: true      # fast default true, deep default false
//	      deny_suspicious: false   # fast default false, deep default true
//	      inspect_responses: true
//	      skip_uninspectable: false
type Config struct {
	Mode               string          `json:"mode"`
	Path               string          `json:"path"`
	OnLookupError      string          `json:"on_lookup_error"`
	DenyTypes          []filetype.Kind `json:"deny_types"`
	AllowUnknown       bool            `json:"allow_unknown"`
	DenySuspicious     bool            `json:"deny_suspicious"`
	InspectResponses   bool            `json:"inspect_responses"`
	InspectDestination bool            `json:"inspect_destination"`
	SkipUninspectable  bool            `json:"skip_uninspectable"`
}

var knownKeys = map[string]bool{
	"mode": true, "path": true, "deny_types": true, "allow_unknown": true,
	"on_lookup_error": true,
	"deny_suspicious": true, "inspect_responses": true, "inspect_destination": true, "skip_uninspectable": true,
}

var validKinds = map[filetype.Kind]bool{
	filetype.Executable: true, filetype.Archive: true, filetype.Script: true, filetype.Pickle: true,
	filetype.Model: true, filetype.Document: true, filetype.Image: true, filetype.Text: true, filetype.Unknown: true,
}

// ParseConfig validates and applies defaults. An empty config is valid
// (enforce, fast, deny executables and scripts).
func ParseConfig(s *structpb.Struct) (*Config, error) {
	c := &Config{Mode: "enforce", Path: "fast", OnLookupError: "allow", DenyTypes: []filetype.Kind{filetype.Executable, filetype.Script},
		AllowUnknown: true, DenySuspicious: false, InspectResponses: true, SkipUninspectable: false}
	if s == nil {
		return c, nil
	}
	m := s.AsMap()
	var unknown []string
	for k := range m {
		if !knownKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown config keys: %s", strings.Join(unknown, ", "))
	}
	if v, ok := m["mode"]; ok {
		str, _ := v.(string)
		if str != "observe" && str != "enforce" {
			return nil, fmt.Errorf("mode must be observe or enforce")
		}
		c.Mode = str
	}
	if v, ok := m["path"]; ok {
		str, _ := v.(string)
		if str != "fast" && str != "deep" {
			return nil, fmt.Errorf("path must be fast or deep")
		}
		c.Path = str
	}
	if c.Path == "deep" {
		c.AllowUnknown, c.DenySuspicious = false, true
	}
	if v, ok := m["on_lookup_error"]; ok {
		str, _ := v.(string)
		if str != "allow" && str != "hold" {
			return nil, fmt.Errorf("on_lookup_error must be allow or hold")
		}
		c.OnLookupError = str
	}
	if v, ok := m["deny_types"]; ok {
		list, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("deny_types must be a list")
		}
		c.DenyTypes = c.DenyTypes[:0]
		for _, item := range list {
			str, _ := item.(string)
			k := filetype.Kind(str)
			if !validKinds[k] {
				return nil, fmt.Errorf("deny_types: unknown kind %q", str)
			}
			c.DenyTypes = append(c.DenyTypes, k)
		}
	}
	boolKey := func(key string, dst *bool) error {
		if v, ok := m[key]; ok {
			b, ok := v.(bool)
			if !ok {
				return fmt.Errorf("%s must be a boolean", key)
			}
			*dst = b
		}
		return nil
	}
	for key, dst := range map[string]*bool{"allow_unknown": &c.AllowUnknown, "deny_suspicious": &c.DenySuspicious,
		"inspect_responses": &c.InspectResponses, "inspect_destination": &c.InspectDestination, "skip_uninspectable": &c.SkipUninspectable} {
		if err := boolKey(key, dst); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Config) denies(k filetype.Kind) bool {
	for _, d := range c.DenyTypes {
		if d == k {
			return true
		}
	}
	return false
}
