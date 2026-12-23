package handlers

import "testing"

func TestPickBillingPhones(t *testing.T) {
	platformStaff := billingContactAdmin{Roles: []string{"superuser"}, ProfilePhone: "+254743793901", PlatformStaff: true}
	founder := billingContactAdmin{Roles: []string{"superuser"}, ProfilePhone: "+254744000000"}
	manager := billingContactAdmin{Roles: []string{"manager"}, ProfilePhone: "+254700000001"}
	adminNoPhone := billingContactAdmin{Roles: []string{"admin"}}
	admin := billingContactAdmin{Roles: []string{"pos_admin"}, PrimaryPhone: "+254711000000", ProfilePhone: "+254722000000"}
	second := billingContactAdmin{Roles: []string{"admin"}, ProfilePhone: "+254733000000"}

	cases := []struct {
		name       string
		admins     []billingContactAdmin
		hq, tenant string
		want       []string
	}{
		{"one admin, then outlet, then tenant", []billingContactAdmin{platformStaff, manager, adminNoPhone, admin, second}, "0745112126", "254706832535",
			[]string{"tenant_admin:+254711000000", "main_outlet:0745112126", "tenant:254706832535"}},
		{"platform staff and managers never get the bill", []billingContactAdmin{platformStaff, manager, adminNoPhone}, "0745112126", "254706832535",
			[]string{"main_outlet:0745112126", "tenant:254706832535"}},
		{"a founder whose only role is superuser comes before the admins", []billingContactAdmin{platformStaff, admin, founder}, "", "",
			[]string{"tenant_admin:+254744000000"}},
		{"the same number in two formats is listed once", nil, "0706832535", "254706832535", []string{"main_outlet:0706832535"}},
		{"nothing known", nil, "", "", nil},
	}
	for _, c := range cases {
		got := pickBillingPhones(c.admins, c.hq, c.tenant)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i, p := range got {
			if p.Source+":"+p.Phone != c.want[i] {
				t.Errorf("%s: [%d] = %s:%s, want %s", c.name, i, p.Source, p.Phone, c.want[i])
			}
		}
	}
}

func TestBusinessAdminRank(t *testing.T) {
	cases := []struct {
		roles []string
		staff bool
		want  int
	}{
		{[]string{"superuser"}, false, rankOwner},        // The Nook's founder
		{[]string{"superuser"}, true, rankNone},          // platform staff supporting the tenant
		{[]string{"superuser", "admin"}, true, rankNone}, // staff stay out whatever else they hold
		{[]string{"owner"}, false, rankOwner},
		{[]string{"admin"}, false, rankAdmin},
		{[]string{"pos_admin"}, false, rankAdmin},
		{[]string{"marketflow_reviewer"}, false, rankNone},
		{[]string{"cashier"}, false, rankNone},
	}
	for _, c := range cases {
		if got := businessAdminRank(c.roles, c.staff); got != c.want {
			t.Errorf("businessAdminRank(%v, staff=%v) = %d, want %d", c.roles, c.staff, got, c.want)
		}
	}
	if isBillingAdminRole([]string{"superuser"}) {
		t.Error("without a staff lookup every superuser counts as platform staff")
	}
}

func TestOutletContactPhone(t *testing.T) {
	meta := map[string]any{"contact_phones": []any{map[string]any{"label": "Branch", "value": "0745112126"}}}
	if got := outletContactPhone(meta); got != "0745112126" {
		t.Fatalf("got %q", got)
	}
	if got := outletContactPhone(map[string]any{"phone": " 0700 "}); got != "0700" {
		t.Fatalf("plain phone: got %q", got)
	}
}
