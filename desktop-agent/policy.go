package main

import (
	"errors"
	"strings"
	"sync"
	"time"
)

type rule struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Match string `json:"matching_mode"`
}

type snapshot struct {
	Schema  int        `json:"schema_version"`
	Device  string     `json:"device_id"`
	Version int64      `json:"policy_version"`
	State   string     `json:"state"`
	Expires *time.Time `json:"expires_at"`
	Server  time.Time  `json:"server_time"`
	TTL     int64      `json:"ttl_seconds"`
	Rules   []rule     `json:"rules"`
}

type policyCache struct {
	mu       sync.RWMutex
	policy   snapshot
	deadline time.Duration
}

func (c *policyCache) accept(in snapshot, device string, sent, received time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if in.Schema != 1 || in.Device != device || in.Version < 0 ||
		(in.State != "ACTIVE" && in.State != "ENDED" && in.State != "INACTIVE") {
		return errors.New("unrecognized policy envelope")
	}
	if in.Version < c.policy.Version {
		return errors.New("stale policy")
	}
	if in.State != "ACTIVE" && (in.TTL != 0 || len(in.Rules) != 0) {
		return errors.New("inactive snapshot carries active rules")
	}
	var deadline time.Duration
	if in.State == "ACTIVE" {
		if in.Expires == nil || in.Server.IsZero() || in.TTL < 0 || in.TTL > 14400 || len(in.Rules) == 0 {
			return errors.New("invalid active policy")
		}
		for _, r := range in.Rules {
			if r.Type != "domain" || r.Match != "domain_and_subdomains" || !validDomain(r.Value) {
				return errors.New("unsupported domain policy")
			}
		}
		ttl := min(in.Expires.Sub(in.Server), time.Duration(in.TTL)*time.Second) - time.Second
		// Starting at send time charges the whole round trip against the server's TTL.
		deadline = sent + max(ttl, 0)
		if ttl <= 0 {
			deadline = 0
		}
	}
	if in.Version == c.policy.Version && c.policy.Device != "" {
		// Equal-version replies can shorten an existing deadline. They cannot
		// replace its rules or revive a policy after its local expiry.
		c.deadline = min(c.deadline, deadline)
		return nil
	}
	c.policy = in
	c.deadline = deadline
	if c.deadline <= received {
		c.deadline = 0
	}
	return nil
}

func (c *policyCache) active(tick time.Duration) (snapshot, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policy, c.policy.State == "ACTIVE" && c.deadline > tick
}

func (c *policyCache) revoke() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = 0
}

func validDomain(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || len(domain) > 253 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func blocked(name string, rules []rule) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, r := range rules {
		if name == r.Value || strings.HasSuffix(name, "."+r.Value) {
			return true
		}
	}
	return false
}
