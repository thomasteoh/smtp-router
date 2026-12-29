// Package rules implements sender allow/deny rules. The router evaluates
// these per send: a `from` address must be allowlisted (or match a domain
// pattern) and must not be denylisted.
package rules

import (
	"fmt"
	"strings"
	"sync"
)

// Rules holds the allowlist and denylist for senders. It is safe for
// concurrent use, so admin changes apply to the next send.
type Rules struct {
	mu    sync.RWMutex
	allow []string
	deny  []string
}

// New builds Rules from allow/deny slices.
func New(allow, deny []string) *Rules {
	r := &Rules{}
	r.Set(allow, deny)
	return r
}

// Set replaces both lists. The slices are copied, so later changes by the
// caller have no effect.
func (r *Rules) Set(allow, deny []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allow = append([]string(nil), allow...)
	r.deny = append([]string(nil), deny...)
}

// Check evaluates a from address. It returns a non-nil error with a reason
// when the sender is denied or not allowed.
func (r *Rules) Check(from string) error {
	if r == nil {
		return fmt.Errorf("rules unavailable")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	f := strings.ToLower(strings.TrimSpace(from))
	for _, d := range r.deny {
		if match(f, d) {
			return fmt.Errorf("sender %q is denied", from)
		}
	}
	// Fail closed: with no allowlist entries nothing may send. An empty
	// allowlist must not become an open relay.
	if len(r.allow) == 0 {
		return fmt.Errorf("sender %q is not allowed (empty allowlist)", from)
	}
	for _, a := range r.allow {
		if match(f, a) {
			return nil
		}
	}
	return fmt.Errorf("sender %q is not allowed", from)
}

// match reports whether addr matches rule. A rule may be an exact address, a
// domain pattern (e.g. "*@example.com") or a bare domain ("example.com").
func match(addr, rule string) bool {
	rule = strings.ToLower(strings.TrimSpace(rule))
	if rule == "" {
		return false
	}
	if !strings.Contains(rule, "@") {
		return strings.HasSuffix(addr, "@"+rule)
	}
	if strings.HasPrefix(rule, "*@") {
		return strings.HasSuffix(addr, "@"+rule[2:])
	}
	return addr == rule
}
