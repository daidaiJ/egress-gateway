package poc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

type Config struct {
	Identities  map[string]*IdentityPolicy `json:"identities"`
	Credentials map[string]*Credential     `json:"credentials"`
}

type IdentityPolicy struct {
	Deny               []Rule                       `json:"deny"`
	Allow              []Rule                       `json:"allow"`
	CredentialRuleSets map[string]CredentialRuleSet `json:"credentialRuleSets"`
}

type Rule struct {
	Name               string   `json:"name"`
	Hosts              []string `json:"hosts"`
	PathPrefixes       []string `json:"pathPrefixes"`
	Methods            []string `json:"methods"`
	CredentialRuleSet  string   `json:"credentialRuleSet"`
	RequireCredentials bool     `json:"requireCredentials"`
}

type CredentialRuleSet struct {
	Rules []CredentialRule `json:"rules"`
}

type CredentialRule struct {
	Host         string   `json:"host"`
	PathPrefixes []string `json:"pathPrefixes"`
	Methods      []string `json:"methods"`
	Credentials  []string `json:"credentials"`
}

type Credential struct {
	Header      string `json:"header"`
	Prefix      string `json:"prefix"`
	Mode        string `json:"mode"`
	Placeholder string `json:"placeholder"`
	Value       string `json:"value"`
}

type Request struct {
	Host   string
	Path   string
	Method string
}

type Decision struct {
	Effect      string
	Reason      string
	Rule        string
	Credentials []string
}

func LoadConfig(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	for id, p := range cfg.Identities {
		for _, r := range p.Allow {
			if r.CredentialRuleSet != "" {
				if _, ok := p.CredentialRuleSets[r.CredentialRuleSet]; !ok {
					return nil, fmt.Errorf("identity %s references unknown credentialRuleSet %q", id, r.CredentialRuleSet)
				}
			}
		}
		for _, r := range p.CredentialRuleSets {
			for _, cr := range r.Rules {
				for _, c := range cr.Credentials {
					cd, ok := cfg.Credentials[c]
					if !ok {
						return nil, fmt.Errorf("unknown credential %q", c)
					}
					switch cd.Mode {
					case "overwrite", "":
					case "placeholder":
						if cd.Placeholder == "" {
							return nil, fmt.Errorf("credential %q placeholder mode needs placeholder", c)
						}
					default:
						return nil, fmt.Errorf("credential %q has unsupported mode %q", c, cd.Mode)
					}
					if strings.EqualFold(cd.Header, "Host") || cd.Header == "" {
						return nil, fmt.Errorf("credential %q has invalid header", c)
					}
				}
			}
		}
	}
	return &cfg, nil
}

var errBadPath = errors.New("non-canonical path")

// CanonicalPath rejects encoded separators, control bytes and parent traversal.
func CanonicalPath(rawPath, escapedPath string) (string, error) {
	if rawPath == "" {
		rawPath = "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", errBadPath
	}
	lowerEsc := strings.ToLower(escapedPath)
	if strings.Contains(lowerEsc, "%2f") || strings.Contains(lowerEsc, "%5c") {
		return "", errBadPath
	}
	if strings.ContainsAny(rawPath, "\\\x00") {
		return "", errBadPath
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." || seg == "." {
			return "", errBadPath
		}
	}
	cleaned := path.Clean(rawPath)
	if cleaned != rawPath && rawPath != "/" {
		// Trailing slash is tolerated only if Clean produces the same prefix.
		if cleaned+"/" != rawPath {
			return "", errBadPath
		}
	}
	return rawPath, nil
}

func matchAny(candidates []string, v string, fold bool) bool {
	if len(candidates) == 0 {
		return true
	}
	for _, c := range candidates {
		if fold {
			if strings.EqualFold(c, v) {
				return true
			}
			continue
		}
		if c == v {
			return true
		}
	}
	return false
}

func matchPathPrefixes(prefixes []string, p string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, pre := range prefixes {
		if p == pre || strings.HasPrefix(p, strings.TrimSuffix(pre, "/")+"/") {
			return true
		}
	}
	return false
}

func ruleMatches(r Rule, req Request) bool {
	if !matchAny(r.Hosts, req.Host, true) {
		return false
	}
	if !matchAny(r.Methods, req.Method, true) {
		return false
	}
	return matchPathPrefixes(r.PathPrefixes, req.Path)
}

// Evaluate applies deny-overrides, allow-list, default-deny for one identity.
func (c *Config) Evaluate(identityKey string, req Request) Decision {
	p, ok := c.Identities[identityKey]
	if !ok {
		return Decision{Effect: "deny", Reason: "no_policy"}
	}
	for _, r := range p.Deny {
		if ruleMatches(r, req) {
			return Decision{Effect: "deny", Reason: "deny_rule", Rule: r.Name}
		}
	}
	for _, r := range p.Allow {
		if !ruleMatches(r, req) {
			continue
		}
		var creds []string
		if r.CredentialRuleSet != "" {
			set := p.CredentialRuleSets[r.CredentialRuleSet]
			creds = resolveCredentials(set, req)
		}
		if r.RequireCredentials && len(creds) == 0 {
			return Decision{Effect: "deny", Reason: "credential_required", Rule: r.Name}
		}
		return Decision{Effect: "allow", Reason: "allow_rule", Rule: r.Name, Credentials: creds}
	}
	return Decision{Effect: "deny", Reason: "default_deny"}
}

func resolveCredentials(set CredentialRuleSet, req Request) []string {
	bestLen := -1
	var out []string
	for _, cr := range set.Rules {
		if !strings.EqualFold(cr.Host, req.Host) {
			continue
		}
		if !matchAny(cr.Methods, req.Method, true) || !matchPathPrefixes(cr.PathPrefixes, req.Path) {
			continue
		}
		// Longest matching path prefix wins; ties keep declaration order.
		l := 0
		for _, p := range cr.PathPrefixes {
			if len(p) > l {
				l = len(p)
			}
		}
		if l > bestLen {
			bestLen = l
			out = append([]string(nil), cr.Credentials...)
		} else if l == bestLen {
			out = append(out, cr.Credentials...)
		}
	}
	seen := make(map[string]struct{}, len(out))
	uniq := out[:0]
	for _, c := range out {
		if _, dup := seen[c]; !dup {
			seen[c] = struct{}{}
			uniq = append(uniq, c)
		}
	}
	return uniq
}

// CredentialSetFor reports whether host has any TLS preflight allow rule.
func (c *Config) PreflightAllowHost(identityKey, host string) bool {
	p, ok := c.Identities[identityKey]
	if !ok {
		return false
	}
	for _, r := range p.Deny {
		if len(r.Hosts) == 0 || matchAny(r.Hosts, host, true) {
			// A host-level deny rule with no path/method constraints rejects the TLS session.
			if len(r.PathPrefixes) == 0 && len(r.Methods) == 0 {
				return false
			}
		}
	}
	for _, r := range p.Allow {
		if matchAny(r.Hosts, host, true) {
			return true
		}
	}
	return false
}
