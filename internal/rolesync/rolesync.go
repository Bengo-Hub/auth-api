// Package rolesync records which service declared which roles, and works out the roles nobody uses.
//
// Each service pushes its role catalogue to POST /api/v1/s2s/roles/sync. Auth keeps a copy of the
// roles (Role rows) and, through this package, a record of every push: an AuditLog row with action
// ActionServiceSynced, resource type "service" and resource id the service key. The newest push of
// a service, merged with the partial pushes made after its last complete one, is what the service
// declares today. auth's own seed records its catalogue the same way, as service SeedService.
//
// The unused-role report (Classify) is pure: the caller loads roles, holders and declarations and
// this package sorts them. Nothing here deletes anything.
package rolesync

import (
	"os"
	"sort"
	"strings"
	"time"
)

// ActionServiceSynced is the AuditLog action of a role catalogue push.
const ActionServiceSynced = "auth.roles.service_synced"

// ResourceType is the AuditLog resource type of a role catalogue push; the resource id is the service.
const ResourceType = "service"

// SeedService is the service name auth's own seed records its catalogue under.
const SeedService = "auth-seed"

// DefaultCoreRoles are roles that are never reported as unused, whoever holds or declares them.
// CORE_ROLES (comma separated) replaces the list.
var DefaultCoreRoles = []string{
	"superuser", "superusers", "admin", "manager", "staff", "member", "customer", "developer", "viewer",
	"client", "guest",
}

// CoreRolesFromEnv reads CORE_ROLES; an empty value gives DefaultCoreRoles.
func CoreRolesFromEnv() []string {
	return ParseCoreRoles(os.Getenv("CORE_ROLES"))
}

// ParseCoreRoles splits a comma separated role list; an empty list gives DefaultCoreRoles.
func ParseCoreRoles(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		code := strings.ToLower(strings.TrimSpace(part))
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultCoreRoles...)
	}
	return out
}

// DeclaredRole is one role in a service's push.
type DeclaredRole struct {
	Code        string   `json:"code"`
	Scope       string   `json:"scope,omitempty"`
	Customer    bool     `json:"customer,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

// Declaration is one push of a service's catalogue.
type Declaration struct {
	Service   string
	Complete  bool
	Roles     []DeclaredRole
	Conflicts []string
	SyncedAt  time.Time
}

// Context is the AuditLog context a declaration is stored as.
func (d Declaration) Context() map[string]any {
	roles := make([]any, 0, len(d.Roles))
	for _, r := range d.Roles {
		m := map[string]any{"code": r.Code}
		if r.Scope != "" {
			m["scope"] = r.Scope
		}
		if r.Customer {
			m["customer"] = true
		}
		if len(r.Permissions) > 0 {
			perms := make([]any, 0, len(r.Permissions))
			for _, p := range r.Permissions {
				perms = append(perms, p)
			}
			m["permissions"] = perms
		}
		roles = append(roles, m)
	}
	ctx := map[string]any{
		"service":  d.Service,
		"complete": d.Complete,
		"roles":    roles,
		"count":    len(d.Roles),
	}
	if len(d.Conflicts) > 0 {
		c := make([]any, 0, len(d.Conflicts))
		for _, s := range d.Conflicts {
			c = append(c, s)
		}
		ctx["conflicts"] = c
	}
	return ctx
}

// FromContext reads a declaration back from its AuditLog row. Unknown or malformed parts are
// skipped, so an old or hand-made row never breaks the report.
func FromContext(service string, at time.Time, ctx map[string]any) Declaration {
	d := Declaration{Service: service, SyncedAt: at}
	if v, ok := ctx["complete"].(bool); ok {
		d.Complete = v
	}
	if list, ok := ctx["roles"].([]any); ok {
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			code, _ := m["code"].(string)
			code = strings.TrimSpace(code)
			if code == "" {
				continue
			}
			r := DeclaredRole{Code: code}
			r.Scope, _ = m["scope"].(string)
			r.Customer, _ = m["customer"].(bool)
			if perms, ok := m["permissions"].([]any); ok {
				for _, p := range perms {
					if s, ok := p.(string); ok && s != "" {
						r.Permissions = append(r.Permissions, s)
					}
				}
			}
			d.Roles = append(d.Roles, r)
		}
	}
	if list, ok := ctx["conflicts"].([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				d.Conflicts = append(d.Conflicts, s)
			}
		}
	}
	return d
}

// Effective merges one service's pushes, newest first, into what it declares today: the newest
// complete push plus every partial push made after it (a partial push, such as one new custom role,
// adds to the catalogue and never replaces it). With no complete push at all, every partial push
// counts. lastSynced is the newest push time.
func Effective(newestFirst []Declaration) (roles map[string]DeclaredRole, lastSynced time.Time, complete bool) {
	roles = map[string]DeclaredRole{}
	for i, d := range newestFirst {
		if i == 0 {
			lastSynced = d.SyncedAt
		}
		for _, r := range d.Roles {
			if _, seen := roles[r.Code]; !seen {
				roles[r.Code] = r
			}
		}
		if d.Complete {
			complete = true
			break
		}
	}
	return roles, lastSynced, complete
}

// RoleRow is a role as the report shows it. Orphan marks permission links whose role has no Role row.
type RoleRow struct {
	Code        string    `json:"role_code"`
	Name        string    `json:"name,omitempty"`
	Scope       string    `json:"scope,omitempty"`
	IsSystem    bool      `json:"is_system"`
	Orphan      bool      `json:"orphan,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	Permissions []string  `json:"permission_codes"`
}

// Inputs are the facts Classify sorts.
type Inputs struct {
	Roles []RoleRow
	// Held are role codes some membership holds (any status) or a signup setting hands out.
	Held map[string]bool
	// DeclaredBy maps a role code to the services whose current declaration names it.
	DeclaredBy map[string][]string
	// SyncedScopes are the services and role scopes that have pushed at least once.
	SyncedScopes map[string]bool
	// Protected are core, customer, platform owner and wildcard roles.
	Protected map[string]bool
}

// Report sorts the roles nobody uses.
//   - Unused: no service declares it, nobody holds it, not protected. Only these can be deleted.
//   - SeedOnly: only auth's own seed declares it and nobody holds it. Deleting it is pointless while
//     the seed recreates it on the next start; remove it from cmd/seed first.
//   - PendingServiceSync: unused, but scoped to a service that has never pushed its catalogue, so it
//     may still be that service's role. It becomes deletable (or disappears) after that service syncs.
type Report struct {
	Unused             []RoleRow `json:"unused"`
	SeedOnly           []RoleRow `json:"seed_only"`
	PendingServiceSync []RoleRow `json:"pending_service_sync"`
}

// Classify sorts in.Roles into the report groups. Roles held, declared by a service or protected are
// left out. Each group is sorted by role code.
func Classify(in Inputs) Report {
	rep := Report{Unused: []RoleRow{}, SeedOnly: []RoleRow{}, PendingServiceSync: []RoleRow{}}
	for _, r := range in.Roles {
		code := r.Code
		if code == "" || in.Protected[code] || in.Held[code] {
			continue
		}
		declared := in.DeclaredBy[code]
		bySeed, byService := false, false
		for _, s := range declared {
			if s == SeedService {
				bySeed = true
			} else {
				byService = true
			}
		}
		switch {
		case byService:
			continue
		case bySeed:
			rep.SeedOnly = append(rep.SeedOnly, r)
		case r.Scope != "" && r.Scope != "platform" && !in.SyncedScopes[r.Scope]:
			rep.PendingServiceSync = append(rep.PendingServiceSync, r)
		default:
			rep.Unused = append(rep.Unused, r)
		}
	}
	for _, list := range []*[]RoleRow{&rep.Unused, &rep.SeedOnly, &rep.PendingServiceSync} {
		sort.Slice(*list, func(i, j int) bool { return (*list)[i].Code < (*list)[j].Code })
	}
	return rep
}

// Refusal says why a role asked for deletion is not deleted.
type Refusal struct {
	RoleCode string `json:"role_code"`
	Reason   string `json:"reason"`
}

// Refusal reasons.
const (
	ReasonNotFound      = "not_found"
	ReasonProtected     = "protected"
	ReasonHeld          = "held"
	ReasonDeclared      = "declared_by_service"
	ReasonSeedOnly      = "declared_by_auth_seed"
	ReasonPendingSync   = "service_never_synced"
	ReasonNotInReport   = "not_unused"
	ReasonInvalidCode   = "invalid_code"
	ReasonDuplicateCode = "duplicate_code"
)

// CheckDeletable returns, for each requested code, why it may not be deleted. A role is deletable only
// when the current report lists it as Unused. An empty result means every code may go.
func CheckDeletable(codes []string, in Inputs, rep Report) []Refusal {
	unused := map[string]bool{}
	for _, r := range rep.Unused {
		unused[r.Code] = true
	}
	seedOnly := map[string]bool{}
	for _, r := range rep.SeedOnly {
		seedOnly[r.Code] = true
	}
	pending := map[string]bool{}
	for _, r := range rep.PendingServiceSync {
		pending[r.Code] = true
	}
	known := map[string]bool{}
	for _, r := range in.Roles {
		known[r.Code] = true
	}
	var out []Refusal
	seen := map[string]bool{}
	for _, raw := range codes {
		code := strings.TrimSpace(raw)
		switch {
		case code == "":
			out = append(out, Refusal{raw, ReasonInvalidCode})
		case seen[code]:
			out = append(out, Refusal{code, ReasonDuplicateCode})
		case unused[code]:
		case in.Protected[code]:
			out = append(out, Refusal{code, ReasonProtected})
		case in.Held[code]:
			out = append(out, Refusal{code, ReasonHeld})
		case seedOnly[code]:
			out = append(out, Refusal{code, ReasonSeedOnly})
		case len(in.DeclaredBy[code]) > 0:
			out = append(out, Refusal{code, ReasonDeclared})
		case pending[code]:
			out = append(out, Refusal{code, ReasonPendingSync})
		case !known[code]:
			out = append(out, Refusal{code, ReasonNotFound})
		default:
			out = append(out, Refusal{code, ReasonNotInReport})
		}
		seen[code] = true
	}
	return out
}
