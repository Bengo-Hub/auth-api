package platformowner

import (
	"reflect"
	"testing"
)

// Owner decision 2026-12-02: only superuser accounts in the platform tenant are platform owners.
// "admin" (and any job role such as COO) is a tenant role, also in the platform tenant.
func TestHasRoleDefault(t *testing.T) {
	t.Cleanup(func() { Configure(nil) })
	Configure(nil)
	cases := []struct {
		name  string
		roles []string
		want  bool
	}{
		{"superuser qualifies", []string{"superuser"}, true},
		{"ERP superusers qualifies", []string{"superusers"}, true},
		{"superuser among other roles qualifies", []string{"ceo", "superuser"}, true},
		{"admin no longer qualifies", []string{"admin"}, false},
		{"admin with a job role does not qualify", []string{"admin", "cto"}, false},
		{"member alone does not qualify", []string{"member"}, false},
		{"custom COO role does not qualify", []string{"COO"}, false},
		{"owner does not qualify", []string{"owner"}, false},
		{"MarketFlow app reviewer does not qualify", []string{"marketflow_reviewer"}, false},
		{"empty roles does not qualify", []string{}, false},
		{"nil roles does not qualify", nil, false},
		{"case sensitive: Superuser does not qualify", []string{"Superuser"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := HasRole(c.roles); got != c.want {
				t.Errorf("HasRole(%v) = %v, want %v", c.roles, got, c.want)
			}
		})
	}
}

// PLATFORM_OWNER_ROLES replaces the list; blanks are dropped and an empty list keeps the default.
func TestConfigure(t *testing.T) {
	t.Cleanup(func() { Configure(nil) })
	cases := []struct {
		name   string
		config []string
		roles  []string
		want   bool
		list   []string
	}{
		{"custom list", []string{"platform_root"}, []string{"platform_root"}, true, []string{"platform_root"}},
		{"custom list drops the default", []string{"platform_root"}, []string{"superuser"}, false, []string{"platform_root"}},
		{"spaces trimmed", []string{" superuser ", ""}, []string{"superuser"}, true, []string{"superuser"}},
		{"empty falls back to default", []string{}, []string{"superusers"}, true, []string{"superuser", "superusers"}},
		{"only blanks falls back to default", []string{" ", ""}, []string{"superuser"}, true, []string{"superuser", "superusers"}},
		{"admin can be configured back on deliberately", []string{"superuser", "admin"}, []string{"admin"}, true, []string{"admin", "superuser"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			Configure(c.config)
			if got := HasRole(c.roles); got != c.want {
				t.Errorf("HasRole(%v) with %v = %v, want %v", c.roles, c.config, got, c.want)
			}
			if got := Roles(); !reflect.DeepEqual(got, c.list) {
				t.Errorf("Roles() = %v, want %v", got, c.list)
			}
			for _, r := range c.list {
				if !IsRole(r) {
					t.Errorf("IsRole(%q) = false", r)
				}
			}
		})
	}
}
