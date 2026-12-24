package tenantmerge

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

// openMergeDB opens an ent client on a fresh schema of the local Postgres, or skips the test.
func openMergeDB(t *testing.T) *ent.Client {
	t.Helper()
	base := os.Getenv("TEST_POSTGRES_URL")
	if base == "" {
		base = "postgres://postgres:postgres@localhost:5432/auth?sslmode=disable"
	}
	db, err := sql.Open("postgres", base)
	if err != nil {
		t.Skipf("postgres: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Skipf("postgres unreachable: %v", err)
	}
	schema := "ent_test_tenant_merge_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE"); _ = db.Close() })
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	client := enttest.Open(t, "postgres", base+sep+"search_path="+schema)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type fakeSubs struct {
	subs map[uuid.UUID]*subscription.TenantSubscription
	err  error
}

func (f fakeSubs) GetTenantSubscription(_ context.Context, id uuid.UUID) (*subscription.TenantSubscription, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.subs[id], nil
}

// fakeRanks ranks like businessAdminRank: superuser 2 unless platform staff, admin 1.
type fakeRanks struct{ staff map[uuid.UUID]bool }

func (fakeRanks) Rank(roles []string, staff bool) int {
	best := 0
	for _, r := range roles {
		switch r {
		case "superuser":
			if staff {
				return 0
			}
			best = 2
		case "admin":
			if best < 1 {
				best = 1
			}
		}
	}
	return best
}

func (f fakeRanks) PlatformStaff(context.Context, []uuid.UUID) (map[uuid.UUID]bool, error) {
	if f.staff == nil {
		return map[uuid.UUID]bool{}, nil
	}
	return f.staff, nil
}

// IsAdmin and MultiOutlet follow member_roles.go: admin and superuser are tenant-wide, a manager
// may work several outlets.
func (fakeRanks) IsAdmin(roles []string) bool {
	return slices.Contains(roles, "admin") || slices.Contains(roles, "superuser")
}

func (fakeRanks) MultiOutlet(roles []string) bool { return slices.Contains(roles, "manager") }

// JoinRoles follows handlers.mergeJoinRoles: admin and superuser become one manager role.
func (r fakeRanks) JoinRoles(roles []string) []string {
	out := []string{}
	for _, role := range roles {
		if r.IsAdmin([]string{role}) {
			role = "manager"
		}
		if !slices.Contains(out, role) {
			out = append(out, role)
		}
	}
	return out
}

func TestDryRunLimitsJoiningAdmin(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	boss := f.c.User.Create().SetEmail("boss@nook.test").SaveX(ctx)
	cook := f.c.User.Create().SetEmail("cook@nook.test").SaveX(ctx)
	f.c.TenantMembership.Create().SetUserID(boss.ID).SetTenantID(f.nook.ID).SetRoles([]string{"admin"}).SetStatus("active").ExecX(ctx)
	f.c.TenantMembership.Create().SetUserID(cook.ID).SetTenantID(f.nook.ID).SetRoles([]string{"cashier"}).SetStatus("active").ExecX(ctx)
	people := map[uuid.UUID]PersonMove{}
	for _, p := range f.run(t).People {
		people[p.UserID] = p
	}
	if p := people[boss.ID]; p.Action != ActionJoin || !p.AdminLimited || !slices.Equal(p.TargetRoles, []string{"manager"}) {
		t.Fatalf("a joining admin must join as a manager, flagged: %+v", p)
	}
	if p := people[cook.ID]; p.AdminLimited || !slices.Equal(p.TargetRoles, []string{"cashier"}) {
		t.Fatalf("a cashier joins as a cashier: %+v", p)
	}
	if p := people[f.anthony.ID]; p.AdminLimited {
		t.Fatalf("someone already in the target keeps the target's roles: %+v", p)
	}
}

func TestDryRunSteps(t *testing.T) {
	f := seedNook(t)
	got := f.run(t).Steps
	want := []string{"subscriptions", "treasury", "marketflow", "notifications"}
	if !slices.Equal(got, want) {
		t.Fatalf("steps = %v, want %v", got, want)
	}
	f.subs.subs[f.nook.ID].ActiveProducts = nil
	if got := f.run(t).Steps; !slices.Equal(got, []string{"subscriptions"}) {
		t.Fatalf("steps = %v, want only subscriptions", got)
	}
}

type nookFixture struct {
	c             *ent.Client
	nook, loft    *ent.Tenant
	taka, anthony *ent.User
	nookMain      *ent.Outlet
	loftPIN       string
	subs          fakeSubs
}

// seedNook builds the 23 Dec 2026 production shape: the-nook (no PIN, MAIN HQ, Taka superuser,
// Anthony admin) and urban-loft (PIN on file, BUSIA HQ, both admin, plan of 5 outlets).
func seedNook(t *testing.T) *nookFixture {
	t.Helper()
	c := openMergeDB(t)
	ctx := context.Background()
	f := &nookFixture{c: c, loftPIN: "P051234567X"}
	logo := "https://cdn.example/nook.png"
	f.nook = c.Tenant.Create().SetName("The Nook").SetSlug("the-nook").SetLogoURL(logo).
		SetMetadata(map[string]any{"contact_phone": "+254700000156"}).SaveX(ctx)
	f.loft = c.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SetTaxPin(f.loftPIN).
		SetBrandColors(map[string]any{"primary": "#6b2a1b"}).SaveX(ctx)
	f.nookMain = c.Outlet.Create().SetTenantID(f.nook.ID).SetCode("MAIN").SetName("Main / HQ").SetIsHq(true).SaveX(ctx)
	c.Outlet.Create().SetTenantID(f.loft.ID).SetCode("BUSIA").SetName("Urban Loft Cafe Busia").SetIsHq(true).ExecX(ctx)
	f.taka = c.User.Create().SetEmail("taka@nook.test").SaveX(ctx)
	f.anthony = c.User.Create().SetEmail("anthony@nook.test").SaveX(ctx)
	for _, m := range []struct {
		u     *ent.User
		t     *ent.Tenant
		roles []string
	}{
		{f.taka, f.nook, []string{"superuser"}}, {f.anthony, f.nook, []string{"admin"}},
		{f.taka, f.loft, []string{"admin"}}, {f.anthony, f.loft, []string{"admin"}},
	} {
		c.TenantMembership.Create().SetUserID(m.u.ID).SetTenantID(m.t.ID).SetRoles(m.roles).SetStatus("active").ExecX(ctx)
	}
	f.subs = fakeSubs{subs: map[uuid.UUID]*subscription.TenantSubscription{
		f.loft.ID: {PlanCode: "POWERSUITE_HOSP_PRO", Limits: map[string]int{"max_outlets": 5}},
		f.nook.ID: {PlanCode: "TREASURY_LITE", ActiveProducts: []string{"auth", "marketflow", "notifications", "subscription", "treasury"}},
	}}
	return f
}

func (f *nookFixture) run(t *testing.T, ticked ...string) *Report {
	t.Helper()
	r, err := New(f.c, f.subs, fakeRanks{}).DryRun(context.Background(), f.nook.ID, f.loft.ID, ticked)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	return r
}

func codes(r *Report) []string {
	out := r.BlockerCodes()
	sort.Strings(out)
	return out
}

func TestDryRunNookIntoUrbanLoft(t *testing.T) {
	f := seedNook(t)
	r := f.run(t)

	if len(r.Outlets) != 1 {
		t.Fatalf("outlets = %+v", r.Outlets)
	}
	o := r.Outlets[0]
	if o.Code != "THE-NOOK" || !o.CodeChanged || o.SourceCode != "MAIN" || o.Name != "The Nook" || o.Sender != outletbrand.SenderOwn {
		t.Fatalf("outlet move = %+v", o)
	}
	if o.Brand.Name != "The Nook" || o.Brand.LogoURL != "https://cdn.example/nook.png" ||
		o.Brand.ContactPhone != "+254700000156" || o.Brand.Sender != outletbrand.SenderOwn {
		t.Fatalf("planned brand = %+v", o.Brand)
	}

	people := map[uuid.UUID]PersonMove{}
	for _, p := range r.People {
		people[p.UserID] = p
	}
	if p := people[f.taka.ID]; p.Action != ActionGainOutlet || !p.RoleLower || p.Email != "taka@nook.test" {
		t.Fatalf("Taka = %+v", p)
	}
	if p := people[f.anthony.ID]; p.Action != ActionGainOutlet || p.RoleLower {
		t.Fatalf("Anthony = %+v", p)
	}

	if got := codes(r); len(got) != 1 || got[0] != BlockTaxPINMissing {
		t.Fatalf("blockers = %v, want [tax_pin_missing]", got)
	}
	if r.CanMerge {
		t.Fatal("a merge with a blocker cannot run")
	}
	if r.TaxPIN.Source != PINMissing || r.TaxPIN.Target != PINOnFile || r.TaxPIN.Match {
		t.Fatalf("tax pin = %+v", r.TaxPIN)
	}
	if !r.Plan.Room || r.Plan.Limit != 5 || r.Plan.TargetOutlets != 1 || r.Plan.Adding != 1 {
		t.Fatalf("plan = %+v", r.Plan)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), f.loftPIN) {
		t.Fatal("the report must never carry a tax PIN")
	}
}

func TestDryRunSamePINCanMerge(t *testing.T) {
	f := seedNook(t)
	f.c.Tenant.UpdateOne(f.nook).SetTaxPin("p051 234567x").ExecX(context.Background())
	r := f.run(t)
	if len(r.Blockers) != 0 || !r.CanMerge || !r.TaxPIN.Match {
		t.Fatalf("blockers = %v, can_merge = %v, pin = %+v", codes(r), r.CanMerge, r.TaxPIN)
	}
}

func TestDryRunBlocksDifferentPINs(t *testing.T) {
	f := seedNook(t)
	f.c.Tenant.UpdateOne(f.nook).SetTaxPin("A000000000B").ExecX(context.Background())
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockTaxPINDiffers {
		t.Fatalf("blockers = %v", got)
	}
}

func TestDryRunBlocksSameDemoAndMerged(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	f.c.Tenant.UpdateOne(f.nook).SetTaxPin(f.loftPIN).ExecX(ctx)
	svc := New(f.c, f.subs, fakeRanks{})

	r, err := svc.DryRun(ctx, f.loft.ID, f.loft.ID, nil)
	if err != nil || len(r.Blockers) != 1 || r.Blockers[0].Code != BlockSameTenant {
		t.Fatalf("same tenant: %v %v", err, codes(r))
	}

	f.c.Tenant.UpdateOne(f.loft).SetIsDemo(true).ExecX(ctx)
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockDemoTenant {
		t.Fatalf("demo: %v", got)
	}
	f.c.Tenant.UpdateOne(f.loft).SetIsDemo(false).SetStatus("merged").ExecX(ctx)
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockTargetMerged {
		t.Fatalf("target merged: %v", got)
	}
	f.c.Tenant.UpdateOne(f.loft).SetStatus("active").ExecX(ctx)

	f.c.TenantMerge.Create().SetSourceTenantID(f.nook.ID).SetTargetTenantID(f.loft.ID).
		SetStatus(string(mergestate.StatusWaitingServices)).SetRequestedBy("owner").ExecX(ctx)
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockMergeOpen {
		t.Fatalf("open merge: %v", got)
	}
	f.c.TenantMerge.Update().SetStatus(string(mergestate.StatusCompleted)).ExecX(ctx)
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockSourceMerged {
		t.Fatalf("source merged: %v", got)
	}
}

func TestDryRunPlanChecks(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	f.c.Tenant.UpdateOne(f.nook).SetTaxPin(f.loftPIN).ExecX(ctx)

	f.subs.subs[f.loft.ID].Limits["max_outlets"] = 1
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockPlanNoRoom {
		t.Fatalf("full plan: %v", got)
	}

	f.c.Tenant.UpdateOne(f.loft).SetSubscriptionExempt(true).ExecX(ctx)
	if r := f.run(t); len(r.Blockers) != 0 || !r.Plan.Exempt || !r.Plan.Room {
		t.Fatalf("exempt target: %v %+v", codes(r), r.Plan)
	}
	f.c.Tenant.UpdateOne(f.loft).SetSubscriptionExempt(false).ExecX(ctx)

	f.subs.subs[f.loft.ID].Limits["max_outlets"] = 0
	if r := f.run(t); len(r.Blockers) != 0 || !r.Plan.Room {
		t.Fatalf("no limit: %v %+v", codes(r), r.Plan)
	}

	f.subs.err = errors.New("subscriptions-api down")
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockPlanUnverified {
		t.Fatalf("lookup failure must block, got %v", got)
	}
	f.subs.err = nil
	delete(f.subs.subs, f.loft.ID)
	if got := codes(f.run(t)); len(got) != 1 || got[0] != BlockPlanUnverified {
		t.Fatalf("no subscription must block, got %v", got)
	}
	r, err := New(f.c, nil, fakeRanks{}).DryRun(ctx, f.nook.ID, f.loft.ID, nil)
	if err != nil || len(r.Blockers) != 1 || r.Blockers[0].Code != BlockPlanUnverified {
		t.Fatalf("no subscription client must block: %v %v", err, codes(r))
	}
}

func TestDryRunCodeSuffix(t *testing.T) {
	f := seedNook(t)
	f.c.Outlet.Create().SetTenantID(f.loft.ID).SetCode("THE-NOOK").SetName("Old pop-up").ExecX(context.Background())
	if o := f.run(t).Outlets[0]; o.Code != "THE-NOOK-2" {
		t.Fatalf("code = %q, want THE-NOOK-2", o.Code)
	}
}

func TestDryRunServicesScope(t *testing.T) {
	f := seedNook(t)
	r := f.run(t, "treasury")
	scope := map[string]ServiceScope{}
	for _, s := range r.Services {
		scope[s.Name] = s
	}
	if len(scope) != len(HistoryServices) {
		t.Fatalf("services = %+v", r.Services)
	}
	if s := scope["treasury"]; !s.Subscribed || !s.Ticked || s.Rows != nil {
		t.Fatalf("treasury = %+v", s)
	}
	if s := scope["marketflow"]; !s.Subscribed || s.Ticked {
		t.Fatalf("marketflow = %+v", s)
	}
	if s := scope["pos"]; s.Subscribed || s.Ticked {
		t.Fatalf("pos = %+v", s)
	}
	if _, err := New(f.c, f.subs, fakeRanks{}).DryRun(context.Background(), f.nook.ID, f.loft.ID, []string{"bogus"}); !errors.Is(err, ErrUnknownService) {
		t.Fatalf("err = %v, want ErrUnknownService", err)
	}
	if _, err := New(f.c, f.subs, fakeRanks{}).DryRun(context.Background(), f.nook.ID, uuid.New(), nil); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("err = %v, want ErrTenantNotFound", err)
	}
}

func TestDryRunJoinAndPlatformStaff(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	guest := f.c.User.Create().SetEmail("support@codevertex.test").SaveX(ctx)
	newbie := f.c.User.Create().SetEmail("chef@nook.test").SaveX(ctx)
	f.c.TenantMembership.Create().SetUserID(guest.ID).SetTenantID(f.nook.ID).SetRoles([]string{"superuser"}).SetStatus("active").ExecX(ctx)
	f.c.TenantMembership.Create().SetUserID(guest.ID).SetTenantID(f.loft.ID).SetRoles([]string{"viewer"}).SetStatus("active").ExecX(ctx)
	f.c.TenantMembership.Create().SetUserID(newbie.ID).SetTenantID(f.nook.ID).SetRoles([]string{"cashier"}).SetStatus("active").ExecX(ctx)
	gone := f.c.User.Create().SetEmail("left@nook.test").SaveX(ctx)
	f.c.TenantMembership.Create().SetUserID(gone.ID).SetTenantID(f.nook.ID).SetRoles([]string{"admin"}).SetStatus("removed").ExecX(ctx)

	r, err := New(f.c, f.subs, fakeRanks{staff: map[uuid.UUID]bool{guest.ID: true}}).DryRun(ctx, f.nook.ID, f.loft.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	people := map[uuid.UUID]PersonMove{}
	for _, p := range r.People {
		people[p.UserID] = p
	}
	if _, has := people[gone.ID]; has {
		t.Fatal("only active members move")
	}
	if p := people[newbie.ID]; p.Action != ActionJoin || p.RoleLower {
		t.Fatalf("new member = %+v", p)
	}
	if p := people[guest.ID]; p.RoleLower {
		t.Fatalf("platform staff support access is not a business role to keep: %+v", p)
	}
}
