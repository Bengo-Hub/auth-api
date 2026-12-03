package auth

import "testing"

// A push never re-scopes a core role or another service's role; it may claim an unscoped or
// platform-scoped non-core role, or refresh its own.
func TestScopeConflict(t *testing.T) {
	cases := []struct {
		code, existing, pushed, want string
	}{
		{"staff", "platform", "erp", "core_role"},
		{"viewer", "platform", "projects", "core_role"},
		{"superuser", "platform", "pos", "core_role"},
		{"client", "projects", "projects", ""},
		{"client", "projects", "ordering", "core_role"},
		{"viewer", "platform", "platform", "core_role"},
		{"accountant", "pos", "treasury", "owned_by_other_scope"},
		{"accountant", "pos", "pos", ""},
		{"project_manager", "", "projects", ""},
		{"stock_clerk", "platform", "inventory", ""},
		{"dispatcher", "logistics", "", ""},
	}
	for _, c := range cases {
		if got := scopeConflict(c.code, c.existing, c.pushed); got != c.want {
			t.Errorf("scopeConflict(%q, %q, %q) = %q, want %q", c.code, c.existing, c.pushed, got, c.want)
		}
	}
}

func TestProtectedRolesCoverCoreCustomerAndOwnerRoles(t *testing.T) {
	p := protectedRoles()
	for _, code := range []string{"superuser", "superusers", "admin", "staff", "viewer", "customer", "client", "student"} {
		if !p[code] {
			t.Errorf("%s is not protected", code)
		}
	}
	if p["project_manager"] {
		t.Error("project_manager must not be protected")
	}
}
