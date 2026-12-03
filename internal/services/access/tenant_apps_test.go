package access

import "testing"

// A customer of Hadia (a tenant on a treasury plan whose tags never include "hadia") keeps the
// hadia signup service: tenant apps are never filtered by the plan. Platform services still are.
func TestCustomerKeepsTenantAppOutsidePlan(t *testing.T) {
	plan := Entitlement{Tags: []string{"treasury"}}
	got := customerServices([]string{"customer"}, []string{"hadia", "ordering"}, plan, map[string]roleInfo{})
	if len(got) != 1 || got[0] != "hadia" {
		t.Fatalf("want [hadia] (ordering is not in the plan), got %v", got)
	}
}

func TestSetTenantAppServices(t *testing.T) {
	defer SetTenantAppServices([]string{"hadia"})
	if !IsTenantApp("Hadia ") {
		t.Fatal("default should hold hadia, case and spaces ignored")
	}
	SetTenantAppServices(nil)
	if !IsTenantApp("hadia") {
		t.Fatal("an empty list must keep the default")
	}
	SetTenantAppServices([]string{" maskani ", ""})
	if IsTenantApp("hadia") || !IsTenantApp("maskani") {
		t.Fatal("the configured list must replace the default")
	}
}
