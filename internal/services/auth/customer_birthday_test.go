package auth

import "testing"

// The created event carries a customer's birthday and nobody else's.
func TestWithCustomerBirthday(t *testing.T) {
	profile := map[string]any{"name": "Amina", "birthday": " 14/12 "}
	if got := withCustomerBirthday(map[string]any{}, "customer", profile)["birthday"]; got != "14/12" {
		t.Fatalf("customer birthday = %v", got)
	}
	for _, role := range []string{"admin", "member", "driver", ""} {
		if _, ok := withCustomerBirthday(map[string]any{}, role, profile)["birthday"]; ok {
			t.Fatalf("role %q must not publish a birthday", role)
		}
	}
	for _, p := range []map[string]any{nil, {"name": "Amina"}, {"birthday": ""}, {"birthday": 14}} {
		if _, ok := withCustomerBirthday(map[string]any{}, "customer", p)["birthday"]; ok {
			t.Fatalf("profile %v must not add a birthday", p)
		}
	}
}
