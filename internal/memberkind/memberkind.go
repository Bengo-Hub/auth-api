// Package memberkind decides what kind of member a tenant membership is (owner request
// 2026-12-02, item 16 of the SSO RBAC plan):
//
//   - system: the person's account is a platform-management account (User.profile account_type
//     "system", for example admin@codevertexafrica.com). It keeps its roles and logins but is never
//     an employee or staff member of any tenant.
//   - customer: every role the membership holds is a customer role (config CUSTOMER_ROLES). A
//     membership with no roles at all is a customer too: it grants nothing a staff member needs.
//   - staff: anyone else.
//
// It also maps the customer-facing apps people sign up through to the service they signed up for
// (config CLIENT_SIGNUP_SERVICES), so a customer membership records its service at signup.
//
// The package has no dependencies, so the access resolver, the auth service and the HTTP handlers
// all import it without a cycle, and one list drives every decision.
package memberkind

import (
	"sort"
	"strings"
	"sync/atomic"
)

// Kinds of member.
const (
	KindStaff    = "staff"
	KindCustomer = "customer"
	KindSystem   = "system"
	// KindAll is the list filter that keeps every kind.
	KindAll = "all"
)

// Account types stored in User.profile under ProfileKey.
const (
	ProfileKey        = "account_type"
	AccountTypeSystem = "system"
	AccountTypePerson = "person"
)

// DefaultCustomerRoles are the customer roles when CUSTOMER_ROLES is empty. customer, member,
// client and isp_customer are seeded by auth-api (cmd/seed); student and parent are the
// self-signup roles of the learning portals; library_member, guest and patient are the customer
// roles the library, hospitality and hospital services push.
var DefaultCustomerRoles = []string{
	"customer", "member", "student", "parent", "client", "isp_customer", "library_member", "guest", "patient",
}

// DefaultClientSignupServices maps each customer-facing OAuth client to the service its customers
// sign up for, when CLIENT_SIGNUP_SERVICES is empty. An OAuth client's own metadata key
// "signup_service" overrides it.
var DefaultClientSignupServices = map[string]string{
	"ordering-ui":        "ordering",
	"codevertex-website": "digitika",
	"projects-portal":    "projects",
	"hadia-ui":           "hadia",
}

var (
	customerRoles  atomic.Pointer[map[string]bool]
	signupServices atomic.Pointer[map[string]string]
)

func init() {
	Configure(nil)
	ConfigureSignupServices(nil)
}

// Configure sets the customer roles (config CUSTOMER_ROLES). Blank entries are dropped; an empty
// list falls back to DefaultCustomerRoles. Role codes match exactly (case sensitive), like tenant
// roles.
func Configure(list []string) {
	set := make(map[string]bool, len(list))
	for _, r := range list {
		if r = strings.TrimSpace(r); r != "" {
			set[r] = true
		}
	}
	if len(set) == 0 {
		for _, r := range DefaultCustomerRoles {
			set[r] = true
		}
	}
	customerRoles.Store(&set)
}

// IsCustomerRole reports whether code is a customer role.
func IsCustomerRole(code string) bool { return (*customerRoles.Load())[code] }

// CustomerRoles returns the configured customer roles, sorted.
func CustomerRoles() []string {
	set := *customerRoles.Load()
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// AllCustomerRoles reports whether every role is a customer role. No roles at all answers true.
func AllCustomerRoles(roles []string) bool {
	set := *customerRoles.Load()
	for _, r := range roles {
		if !set[r] {
			return false
		}
	}
	return true
}

// AccountType returns a user's account type from their profile: "system" when it is marked so,
// else "person".
func AccountType(profile map[string]any) string {
	if v, ok := profile[ProfileKey].(string); ok && strings.EqualFold(strings.TrimSpace(v), AccountTypeSystem) {
		return AccountTypeSystem
	}
	return AccountTypePerson
}

// IsSystem reports a system account.
func IsSystem(profile map[string]any) bool { return AccountType(profile) == AccountTypeSystem }

// TokenAccountType is the account_type token claim: "system" for a system account, else empty (the
// claim is left out).
func TokenAccountType(profile map[string]any) string {
	if IsSystem(profile) {
		return AccountTypeSystem
	}
	return ""
}

// ParseAccountType validates a requested account type ("system" or "person").
func ParseAccountType(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case AccountTypeSystem:
		return AccountTypeSystem, true
	case AccountTypePerson:
		return AccountTypePerson, true
	}
	return "", false
}

// Kind decides a membership's kind from the member's account type and roles.
func Kind(accountType string, roles []string) string {
	if accountType == AccountTypeSystem {
		return KindSystem
	}
	if AllCustomerRoles(roles) {
		return KindCustomer
	}
	return KindStaff
}

// ParseFilter validates a ?kind= list filter. Empty means all.
func ParseFilter(s string) (string, bool) {
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case "", KindAll:
		return KindAll, true
	case KindStaff, KindCustomer, KindSystem:
		return v, true
	}
	return "", false
}

// Matches reports whether a member of kind passes filter.
func Matches(filter, kind string) bool { return filter == KindAll || filter == kind }

// ConfigureSignupServices sets the client to service map (config CLIENT_SIGNUP_SERVICES, entries
// "client=service"). Malformed or blank entries are dropped; an empty result falls back to
// DefaultClientSignupServices.
func ConfigureSignupServices(entries []string) {
	m := map[string]string{}
	for _, e := range entries {
		client, service, ok := strings.Cut(e, "=")
		client, service = strings.TrimSpace(client), strings.ToLower(strings.TrimSpace(service))
		if !ok || client == "" || service == "" {
			continue
		}
		m[client] = service
	}
	if len(m) == 0 {
		for k, v := range DefaultClientSignupServices {
			m[k] = v
		}
	}
	signupServices.Store(&m)
}

// SignupService returns the service customers of clientID sign up for, or "" when the client is
// not mapped.
func SignupService(clientID string) string {
	return (*signupServices.Load())[strings.TrimSpace(clientID)]
}

// SignupServices returns the configured client to service map (a copy).
func SignupServices() map[string]string {
	src := *signupServices.Load()
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
