package rolesync

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestParseCoreRoles(t *testing.T) {
	if got := ParseCoreRoles(""); !reflect.DeepEqual(got, DefaultCoreRoles) {
		t.Fatalf("empty CORE_ROLES = %v, want the default", got)
	}
	if got := ParseCoreRoles(" Admin, staff,,admin "); !reflect.DeepEqual(got, []string{"admin", "staff"}) {
		t.Fatalf("got %v", got)
	}
}

// A declaration survives the trip through the AuditLog JSON context column.
func TestDeclarationRoundTrip(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	d := Declaration{Service: "projects", Complete: true, SyncedAt: at,
		Roles: []DeclaredRole{
			{Code: "project_manager", Scope: "projects", Permissions: []string{"projects.tasks.manage"}},
			{Code: "client", Scope: "projects", Customer: true},
		},
		Conflicts: []string{"viewer: core_role"}}
	raw, err := json.Marshal(d.Context())
	if err != nil {
		t.Fatal(err)
	}
	var ctx map[string]any
	if err := json.Unmarshal(raw, &ctx); err != nil {
		t.Fatal(err)
	}
	got := FromContext("projects", at, ctx)
	if !reflect.DeepEqual(got, d) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, d)
	}
}

func TestFromContextIgnoresJunk(t *testing.T) {
	got := FromContext("x", time.Time{}, map[string]any{"roles": []any{"bad", map[string]any{"code": ""}, map[string]any{"code": "ok", "permissions": []any{1, "p"}}}})
	if len(got.Roles) != 1 || got.Roles[0].Code != "ok" || !reflect.DeepEqual(got.Roles[0].Permissions, []string{"p"}) {
		t.Fatalf("got %+v", got.Roles)
	}
}

// Partial pushes after the newest complete one add to it; older pushes are ignored.
func TestEffective(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	newestFirst := []Declaration{
		{Roles: []DeclaredRole{{Code: "custom_a"}}, SyncedAt: t0.Add(3 * time.Hour)},
		{Complete: true, Roles: []DeclaredRole{{Code: "pm"}, {Code: "viewer"}}, SyncedAt: t0.Add(2 * time.Hour)},
		{Complete: true, Roles: []DeclaredRole{{Code: "retired"}}, SyncedAt: t0},
	}
	roles, last, complete := Effective(newestFirst)
	if !complete || !last.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("complete=%v last=%v", complete, last)
	}
	if len(roles) != 3 || roles["retired"].Code != "" || roles["custom_a"].Code == "" {
		t.Fatalf("roles = %v", roles)
	}
	if r, _, c := Effective(nil); len(r) != 0 || c {
		t.Fatal("no pushes declares nothing")
	}
}

func classifyInputs() Inputs {
	return Inputs{
		Roles: []RoleRow{
			{Code: "staff", Scope: "platform"},           // protected
			{Code: "cashier", Scope: "pos"},              // held
			{Code: "project_manager", Scope: "projects"}, // declared by projects
			{Code: "pharmacist", Scope: "pos"},           // declared by the seed only
			{Code: "doctor", Scope: "hospital"},          // hospital never synced
			{Code: "old_custom", Scope: "platform"},      // unused
			{Code: "ghost", Orphan: true},                // orphan links, unused
			{Code: "stale_pos", Scope: "pos"},            // pos synced, no longer declares it
		},
		Held:         map[string]bool{"cashier": true},
		DeclaredBy:   map[string][]string{"project_manager": {"projects"}, "pharmacist": {SeedService}, "cashier": {"pos"}},
		SyncedScopes: map[string]bool{"projects": true, "pos": true, SeedService: true},
		Protected:    map[string]bool{"staff": true},
	}
}

func codes(rows []RoleRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Code)
	}
	return out
}

func TestClassify(t *testing.T) {
	rep := Classify(classifyInputs())
	if got := codes(rep.Unused); !reflect.DeepEqual(got, []string{"ghost", "old_custom", "stale_pos"}) {
		t.Errorf("unused = %v", got)
	}
	if got := codes(rep.SeedOnly); !reflect.DeepEqual(got, []string{"pharmacist"}) {
		t.Errorf("seed only = %v", got)
	}
	if got := codes(rep.PendingServiceSync); !reflect.DeepEqual(got, []string{"doctor"}) {
		t.Errorf("pending = %v", got)
	}
}

// The delete guard refuses anything the report does not call unused, and names why.
func TestCheckDeletable(t *testing.T) {
	in := classifyInputs()
	rep := Classify(in)
	if refused := CheckDeletable([]string{"old_custom", "ghost"}, in, rep); len(refused) != 0 {
		t.Fatalf("unused roles refused: %v", refused)
	}
	got := CheckDeletable([]string{"staff", "cashier", "project_manager", "pharmacist", "doctor", "nope", " ", "old_custom", "old_custom"}, in, rep)
	want := []Refusal{
		{"staff", ReasonProtected},
		{"cashier", ReasonHeld},
		{"project_manager", ReasonDeclared},
		{"pharmacist", ReasonSeedOnly},
		{"doctor", ReasonPendingSync},
		{"nope", ReasonNotFound},
		{" ", ReasonInvalidCode},
		{"old_custom", ReasonDuplicateCode},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refusals:\n got %v\nwant %v", got, want)
	}
}
