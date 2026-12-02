package usecase

import "testing"

func TestRoleFitsUseCases(t *testing.T) {
	m := DefaultRoleUseCases
	cases := []struct {
		role string
		ucs  []string
		want bool
	}{
		{"waiter", []string{"hospitality"}, true},
		{"waiter", []string{"restaurant"}, true}, // alias of hospitality
		{"waiter", []string{"retail"}, false},
		{"waiter", []string{"grocery"}, false}, // alias of retail
		{"waiter", []string{"retail", "hospitality"}, true},
		{"waiter", nil, true},                 // no use case: no filter
		{"waiter", []string{"pos"}, true},     // unknown to the map: no filter
		{"waiter", []string{"library"}, true}, // catalogue code the map never mentions
		{"kitchen", []string{"quick_service"}, true},
		{"technician", []string{"hospitality"}, false},
		{"cashier", []string{"retail"}, true}, // not scoped by use case
		{"admin", []string{"retail"}, true},
	}
	for _, c := range cases {
		if got := RoleFitsUseCases(c.role, c.ucs, m); got != c.want {
			t.Errorf("RoleFitsUseCases(%q, %v) = %v, want %v", c.role, c.ucs, got, c.want)
		}
	}
}

func TestParseRoleUseCases(t *testing.T) {
	m, err := ParseRoleUseCases("")
	if err != nil || len(m) != len(DefaultRoleUseCases) {
		t.Fatalf("empty value: got %v, %v; want the default map", m, err)
	}
	m, err = ParseRoleUseCases(`{" Waiter ": ["restaurant", "cafe"], "": ["retail"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := m["waiter"]; len(got) != 2 || got[0] != "hospitality" || got[1] != "hospitality" {
		t.Fatalf("aliases not canonicalised: %v", got)
	}
	if _, ok := m[""]; ok {
		t.Fatal("blank role kept")
	}
	if _, err := ParseRoleUseCases("{not json"); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}
