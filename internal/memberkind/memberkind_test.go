package memberkind

import (
	"reflect"
	"sort"
	"testing"
)

func TestKind(t *testing.T) {
	t.Cleanup(func() { Configure(nil) })
	Configure(nil)
	cases := []struct {
		name        string
		accountType string
		roles       []string
		want        string
	}{
		{"customer only", AccountTypePerson, []string{"customer"}, KindCustomer},
		{"student and parent", AccountTypePerson, []string{"student", "parent"}, KindCustomer},
		{"member is a customer role", AccountTypePerson, []string{"member"}, KindCustomer},
		{"projects client", AccountTypePerson, []string{"client"}, KindCustomer},
		{"isp subscriber", AccountTypePerson, []string{"isp_customer"}, KindCustomer},
		{"no roles at all is a customer", AccountTypePerson, nil, KindCustomer},
		{"empty roles is a customer", AccountTypePerson, []string{}, KindCustomer},
		{"cashier is staff", AccountTypePerson, []string{"cashier"}, KindStaff},
		{"staff role with a customer role is staff", AccountTypePerson, []string{"coo", "student"}, KindStaff},
		{"admin is staff", AccountTypePerson, []string{"admin"}, KindStaff},
		{"driver is staff", AccountTypePerson, []string{"driver"}, KindStaff},
		{"unknown role is staff", AccountTypePerson, []string{"head_chef"}, KindStaff},
		{"case sensitive: Customer is staff", AccountTypePerson, []string{"Customer"}, KindStaff},
		{"system account with staff roles", AccountTypeSystem, []string{"superuser"}, KindSystem},
		{"system account with customer roles", AccountTypeSystem, []string{"customer"}, KindSystem},
		{"blank account type is a person", "", []string{"customer"}, KindCustomer},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Kind(c.accountType, c.roles); got != c.want {
				t.Errorf("Kind(%q, %v) = %q, want %q", c.accountType, c.roles, got, c.want)
			}
		})
	}
}

// CUSTOMER_ROLES replaces the list; blanks are dropped and an empty list keeps the default.
func TestConfigure(t *testing.T) {
	t.Cleanup(func() { Configure(nil) })
	cases := []struct {
		name   string
		config []string
		role   string
		want   bool
		list   []string
	}{
		{"default list", nil, "patient", true, DefaultCustomerRoles},
		{"custom list", []string{"subscriber"}, "subscriber", true, []string{"subscriber"}},
		{"custom list drops the default", []string{"subscriber"}, "customer", false, []string{"subscriber"}},
		{"spaces trimmed", []string{" customer ", ""}, "customer", true, []string{"customer"}},
		{"only blanks falls back to default", []string{" ", ""}, "guest", true, DefaultCustomerRoles},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			Configure(c.config)
			if got := IsCustomerRole(c.role); got != c.want {
				t.Errorf("IsCustomerRole(%q) with %v = %v, want %v", c.role, c.config, got, c.want)
			}
			want := append([]string(nil), c.list...)
			sort.Strings(want)
			if got := CustomerRoles(); !reflect.DeepEqual(got, want) {
				t.Errorf("CustomerRoles() = %v, want %v", got, want)
			}
		})
	}
}

func TestAccountType(t *testing.T) {
	cases := []struct {
		name    string
		profile map[string]any
		want    string
		claim   string
	}{
		{"nil profile", nil, AccountTypePerson, ""},
		{"no key", map[string]any{"name": "A"}, AccountTypePerson, ""},
		{"system", map[string]any{ProfileKey: "system"}, AccountTypeSystem, AccountTypeSystem},
		{"system any case", map[string]any{ProfileKey: " System "}, AccountTypeSystem, AccountTypeSystem},
		{"person", map[string]any{ProfileKey: "person"}, AccountTypePerson, ""},
		{"not a string", map[string]any{ProfileKey: true}, AccountTypePerson, ""},
		{"unknown value", map[string]any{ProfileKey: "robot"}, AccountTypePerson, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := AccountType(c.profile); got != c.want {
				t.Errorf("AccountType = %q, want %q", got, c.want)
			}
			if got := TokenAccountType(c.profile); got != c.claim {
				t.Errorf("TokenAccountType = %q, want %q", got, c.claim)
			}
		})
	}
}

func TestParseAccountTypeAndFilter(t *testing.T) {
	for in, want := range map[string]string{"system": "system", "PERSON": "person", " person ": "person"} {
		if got, ok := ParseAccountType(in); !ok || got != want {
			t.Errorf("ParseAccountType(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "staff", "admin"} {
		if _, ok := ParseAccountType(bad); ok {
			t.Errorf("ParseAccountType(%q) accepted", bad)
		}
	}
	filters := map[string]string{"": KindAll, "all": KindAll, "Staff": KindStaff, "customer": KindCustomer, "system": KindSystem}
	for in, want := range filters {
		if got, ok := ParseFilter(in); !ok || got != want {
			t.Errorf("ParseFilter(%q) = %q, %v", in, got, ok)
		}
	}
	if _, ok := ParseFilter("employees"); ok {
		t.Error("ParseFilter accepted an unknown kind")
	}
	if !Matches(KindAll, KindSystem) || !Matches(KindStaff, KindStaff) || Matches(KindStaff, KindSystem) || Matches(KindCustomer, KindStaff) {
		t.Error("Matches gave a wrong answer")
	}
}

func TestConfigureSignupServices(t *testing.T) {
	t.Cleanup(func() { ConfigureSignupServices(nil) })
	ConfigureSignupServices(nil)
	if got := SignupService("ordering-ui"); got != "ordering" {
		t.Errorf("default ordering-ui = %q", got)
	}
	if got := SignupService("codevertex-website"); got != "digitika" {
		t.Errorf("default codevertex-website = %q", got)
	}
	if got := SignupService("pos-ui"); got != "" {
		t.Errorf("staff app mapped to %q", got)
	}
	ConfigureSignupServices([]string{"shop-ui = Ordering", "bad", "=x", "y="})
	if got := SignupService("shop-ui"); got != "ordering" {
		t.Errorf("custom shop-ui = %q", got)
	}
	if got := SignupService("ordering-ui"); got != "" {
		t.Errorf("custom list kept the default: %q", got)
	}
	ConfigureSignupServices([]string{"bad"})
	if got := SignupServices(); !reflect.DeepEqual(got, DefaultClientSignupServices) {
		t.Errorf("malformed-only list = %v, want the default", got)
	}
}
