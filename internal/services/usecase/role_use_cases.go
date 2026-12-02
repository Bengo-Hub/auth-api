package usecase

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DefaultRoleUseCases maps floor roles that only make sense for some kinds of business to the use
// cases (catalogue codes) that run that kind of floor. A role not listed here fits every business.
// It mirrors pos-api's rbac/use_case_scope.go. Config ROLE_USE_CASES (JSON, same shape) replaces it.
var DefaultRoleUseCases = map[string][]string{
	"floor_supervisor": {"hospitality"},
	"waiter":           {"hospitality"},
	"bar":              {"hospitality"},
	"kitchen":          {"hospitality", "quick_service"},
	"barista":          {"hospitality", "quick_service"},
	"receptionist":     {"hospitality", "retail", "warehouse", "services"},
	"technician":       {"services"},
}

// ParseRoleUseCases reads a ROLE_USE_CASES JSON object ({"role": ["use_case", ...]}). An empty
// value returns the default map. Use case values may be codes or aliases.
func ParseRoleUseCases(raw string) (map[string][]string, error) {
	if strings.TrimSpace(raw) == "" {
		return DefaultRoleUseCases, nil
	}
	var m map[string][]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, fmt.Errorf("ROLE_USE_CASES: %w", err)
	}
	out := make(map[string][]string, len(m))
	for role, ucs := range m {
		role = strings.ToLower(strings.TrimSpace(role))
		if role == "" {
			continue
		}
		for _, uc := range ucs {
			if c := Canonical(uc); c != "" {
				out[role] = append(out[role], c)
			}
		}
	}
	return out, nil
}

// RoleFitsUseCases reports whether role suits a business with tenantUseCases under the map m.
// A role not in m fits everywhere. A tenant with no use case, or only use cases the map never
// mentions (a plain "pos" tenant, say), says nothing about its floor, so every role fits: a missing
// or unknown use case never empties the list.
func RoleFitsUseCases(role string, tenantUseCases []string, m map[string][]string) bool {
	want, scoped := m[role]
	if !scoped {
		return true
	}
	mentioned := map[string]bool{}
	for _, ucs := range m {
		for _, uc := range ucs {
			mentioned[uc] = true
		}
	}
	allowed := make(map[string]bool, len(want))
	for _, uc := range want {
		allowed[uc] = true
	}
	informative := false
	for _, raw := range tenantUseCases {
		uc := Canonical(raw)
		if !mentioned[uc] {
			continue
		}
		informative = true
		if allowed[uc] {
			return true
		}
	}
	return !informative
}
