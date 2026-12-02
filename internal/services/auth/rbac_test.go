package auth

import "testing"

// The platform owner rule itself is tested in internal/platformowner (PLATFORM_OWNER_ROLES). The
// wildcard roles are the all-permission roles the anti-escalation rule treats as holding every
// permission; admin stays one of them although it is no longer a platform owner role.
func TestIsWildcardRole(t *testing.T) {
	cases := []struct {
		code string
		want bool
	}{
		{"superuser", true},
		{"superusers", true},
		{"admin", true},
		{"manager", false},
		{"cto", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsWildcardRole(c.code); got != c.want {
			t.Errorf("IsWildcardRole(%q) = %v, want %v", c.code, got, c.want)
		}
	}
}
