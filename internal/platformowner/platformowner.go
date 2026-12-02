// Package platformowner decides who is a platform owner: an active member of the platform tenant
// ("codevertex") holding one of the platform owner roles. The roles come from config
// (PLATFORM_OWNER_ROLES, default "superuser,superusers"; owner decision 2026-12-02). The tenant
// role "admin" is NOT a platform owner role: in the platform tenant it is a tenant admin like in
// any other organisation.
//
// Every place that derives is_platform_owner (token minting, /me, the login cache, OIDC
// /authorize and /token, the access resolver) calls HasRole, so the rule lives in one place. The
// package has no dependencies, so the auth service, the access resolver and the HTTP handlers can
// all import it without a cycle.
package platformowner

import (
	"sort"
	"strings"
	"sync/atomic"
)

// TenantSlug is the slug of the platform (owner) tenant.
const TenantSlug = "codevertex"

// DefaultRoles are the platform owner roles when PLATFORM_OWNER_ROLES is empty.
var DefaultRoles = []string{"superuser", "superusers"}

var roles atomic.Pointer[map[string]bool]

func init() { Configure(nil) }

// Configure sets the platform owner roles (config PLATFORM_OWNER_ROLES). Blank entries are dropped;
// an empty list falls back to DefaultRoles, so a missing setting never leaves the platform without
// owners or makes every role one. Role codes match exactly (case sensitive), like tenant roles.
func Configure(list []string) {
	set := make(map[string]bool, len(list))
	for _, r := range list {
		if r = strings.TrimSpace(r); r != "" {
			set[r] = true
		}
	}
	if len(set) == 0 {
		for _, r := range DefaultRoles {
			set[r] = true
		}
	}
	roles.Store(&set)
}

// IsRole reports whether code is a platform owner role.
func IsRole(code string) bool { return (*roles.Load())[code] }

// HasRole reports whether any of memberRoles is a platform owner role. Callers apply it to the
// roles of a platform tenant membership only: the same role in any other tenant is a tenant role.
func HasRole(memberRoles []string) bool {
	set := *roles.Load()
	for _, r := range memberRoles {
		if set[r] {
			return true
		}
	}
	return false
}

// Roles returns the configured platform owner roles, sorted.
func Roles() []string {
	set := *roles.Load()
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
