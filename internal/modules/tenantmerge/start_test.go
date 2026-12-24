package tenantmerge

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
	"github.com/bengobox/auth-api/internal/services/appoutlet"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

// readyNook is the Nook fixture with both PINs the same, so nothing blocks.
func readyNook(t *testing.T) *nookFixture {
	t.Helper()
	f := seedNook(t)
	f.c.Tenant.UpdateOne(f.nook).SetTaxPin(f.loftPIN).ExecX(context.Background())
	return f
}

func (f *nookFixture) start(t *testing.T, confirm string) (*ent.TenantMerge, *Report, error) {
	t.Helper()
	return New(f.c, f.subs, fakeRanks{}).Start(context.Background(), StartInput{
		SourceID: f.nook.ID, TargetID: f.loft.ID, Services: []string{"treasury"}, ConfirmSlug: confirm, RequestedBy: "owner-1",
	})
}

func TestStartMovesTheAccount(t *testing.T) {
	ctx := context.Background()
	f := readyNook(t)
	c := f.c
	c.Outlet.UpdateOne(f.nookMain).SetMetadata(map[string]any{
		"contact_phones": []any{map[string]any{"label": "Front desk", "value": "+254700000156"}},
	}).ExecX(ctx)
	app := c.App.Create().SetName("The Nook panel").SetClientID("nook-panel").SetKeyHash("h").SetKeyPrefix("cvx_nook").
		SetTenantID(f.nook.ID).SetMetadata(map[string]any{"kept": "yes"}).SaveX(ctx)
	client := c.OAuthClient.Create().SetClientID("nook-sso").SetName("The Nook").SetTenantID(f.nook.ID.String()).SaveX(ctx)
	domain := c.TenantDomain.Create().SetTenantID(f.nook.ID).SetService("ordering").SetHostname("thenook.example").SaveX(ctx)
	c.User.UpdateOne(f.taka).SetPrimaryTenantID(f.nook.ID.String()).ExecX(ctx)

	m, rep, err := f.start(t, "the-nook")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !rep.CanMerge || m.Status != string(mergestate.StatusWaitingServices) {
		t.Fatalf("merge = %s, report can_merge = %v", m.Status, rep.CanMerge)
	}

	o := c.Outlet.GetX(ctx, f.nookMain.ID)
	if o.TenantID != f.loft.ID || o.Code != "THE-NOOK" || o.Name != "The Nook" || o.IsHq {
		t.Fatalf("outlet = %+v", o)
	}
	if _, has := o.Metadata["contact_phones"]; !has {
		t.Fatalf("the outlet's own metadata must be kept, got %v", o.Metadata)
	}
	if b, _ := o.Metadata["brand"].(map[string]any); b["name"] != "The Nook" || b["sender"] != outletbrand.SenderOwn {
		t.Fatalf("brand = %v", o.Metadata["brand"])
	}

	for _, u := range []*ent.User{f.taka, f.anthony} {
		n := c.TenantMembership.Query().Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(f.loft.ID)).CountX(ctx)
		if n != 1 {
			t.Fatalf("%s has %d memberships in urban-loft, want 1", u.Email, n)
		}
		old := c.TenantMembership.Query().Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(f.nook.ID)).OnlyX(ctx)
		if old.Status != statusMerged {
			t.Fatalf("the-nook membership of %s = %s, want merged", u.Email, old.Status)
		}
	}
	if got := c.User.GetX(ctx, f.taka.ID).PrimaryTenantID; got != f.loft.ID.String() {
		t.Fatalf("primary tenant = %q, want urban-loft", got)
	}

	if a := c.App.GetX(ctx, app.ID); a.TenantID == nil || *a.TenantID != f.loft.ID {
		t.Fatalf("app tenant = %v", a.TenantID)
	} else if o := appoutlet.Of(a.Metadata); o == nil || *o != f.nookMain.ID || a.Metadata["kept"] != "yes" {
		t.Fatalf("the panel must act for The Nook's outlet only, keeping its metadata: %v", a.Metadata)
	}
	if oc := c.OAuthClient.GetX(ctx, client.ID); oc.TenantID != f.loft.ID.String() {
		t.Fatalf("oauth client tenant = %q", oc.TenantID)
	}
	if d := c.TenantDomain.GetX(ctx, domain.ID); d.TenantID != f.loft.ID || d.OutletID == nil || *d.OutletID != f.nookMain.ID {
		t.Fatalf("domain = %+v", d)
	}

	s := c.Tenant.GetX(ctx, f.nook.ID)
	if s.Status != statusMerged || s.Metadata["merged_into"] != f.loft.ID.String() || s.Metadata["merged_into_slug"] != "urban-loft" ||
		s.Metadata["merge_id"] != m.ID.String() || s.Metadata["merged_at"] == nil ||
		s.Metadata[MetaMergedIntoOutlet] != f.nookMain.ID.String() {
		t.Fatalf("source = %s %v", s.Status, s.Metadata)
	}

	if m.Steps["account"].Status != mergestate.StepDone {
		t.Fatalf("steps = %v", m.Steps)
	}
	for _, name := range []string{"subscriptions", "treasury", "marketflow", "notifications"} {
		if m.Steps[name].Status != mergestate.StepPending {
			t.Fatalf("step %s = %v", name, m.Steps[name])
		}
	}
	if m.OutletMap[f.nookMain.ID.String()] != f.nookMain.ID.String() {
		t.Fatalf("outlet map = %v", m.OutletMap)
	}

	ev := c.OutboxEvent.Query().Where(outboxevent.AggregateType("auth.tenant.merge"), outboxevent.EventType("requested")).OnlyX(ctx)
	var event struct {
		Payload map[string]any `json:"payload"`
	}
	if err := json.Unmarshal(ev.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.Payload["merge_id"] != m.ID.String() || event.Payload["source_slug"] != "the-nook" || event.Payload["target_slug"] != "urban-loft" ||
		event.Payload["hq_outlet_id"] != f.nookMain.ID.String() {
		t.Fatalf("merge requested = %v", event.Payload)
	}
	steps, _ := event.Payload["steps"].([]any)
	if len(steps) != 4 {
		t.Fatalf("steps in event = %v", steps)
	}
	if strings.Contains(string(ev.Payload), f.loftPIN) {
		t.Fatal("the merge event must not carry a tax PIN")
	}
	if n := c.OutboxEvent.Query().Where(outboxevent.AggregateID(f.nookMain.ID), outboxevent.EventType("updated")).CountX(ctx); n != 1 {
		t.Fatalf("outlet updated events = %d, want 1", n)
	}
}

func TestStartRefusesBlockedOrMistyped(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t) // the-nook has no PIN
	_, rep, err := f.start(t, "the-nook")
	var blocked *BlockedError
	if !errors.As(err, &blocked) || !errors.Is(err, ErrBlocked) || rep == nil || rep.CanMerge {
		t.Fatalf("err = %v", err)
	}
	if o := f.c.Outlet.GetX(ctx, f.nookMain.ID); o.TenantID != f.nook.ID {
		t.Fatal("a blocked merge must move nothing")
	}
	if n := f.c.TenantMerge.Query().CountX(ctx); n != 0 {
		t.Fatalf("a blocked merge must not be recorded, got %d rows", n)
	}

	f.c.Tenant.UpdateOne(f.nook).SetTaxPin(f.loftPIN).ExecX(ctx)
	if _, _, err := f.start(t, "urban-loft"); !errors.Is(err, ErrConfirmMismatch) {
		t.Fatalf("err = %v, want ErrConfirmMismatch", err)
	}
}

func TestStartTwiceStartsOnce(t *testing.T) {
	f := readyNook(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = f.start(t, "the-nook")
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var blocked *BlockedError
		switch {
		case err == nil:
			ok++
		case !errors.As(err, &blocked) || !slices.Contains(blocked.Report.BlockerCodes(), BlockMergeOpen):
			t.Fatalf("the losing start must be blocked by the open merge, got %v", err)
		}
	}
	if ok != 1 || f.c.TenantMerge.Query().CountX(context.Background()) != 1 {
		t.Fatalf("starts that won = %d", ok)
	}
}

func TestStartMemberOutlets(t *testing.T) {
	ctx := context.Background()
	f := readyNook(t)
	c := f.c
	limited := c.User.Create().SetEmail("limited@loft.test").SaveX(ctx)
	open := c.User.Create().SetEmail("open@loft.test").SaveX(ctx)
	busiaID := c.Outlet.Query().Where(outlet.TenantID(f.loft.ID), outlet.Code("BUSIA")).OnlyX(ctx).ID.String()
	cook := c.User.Create().SetEmail("cook@nook.test").SaveX(ctx)
	for _, u := range []*ent.User{limited, open} {
		c.TenantMembership.Create().SetUserID(u.ID).SetTenantID(f.nook.ID).SetRoles([]string{"cashier"}).SetStatus("active").ExecX(ctx)
	}
	c.TenantMembership.Create().SetUserID(limited.ID).SetTenantID(f.loft.ID).SetRoles([]string{"manager"}).
		SetOutletIds([]string{busiaID}).SetStatus("active").ExecX(ctx)
	c.TenantMembership.Create().SetUserID(open.ID).SetTenantID(f.loft.ID).SetRoles([]string{"manager"}).SetStatus("active").ExecX(ctx)
	c.TenantMembership.Create().SetUserID(cook.ID).SetTenantID(f.nook.ID).SetRoles([]string{"cashier"}).
		SetOutletID(f.nookMain.ID).SetStatus("active").ExecX(ctx)
	desk := c.User.Create().SetEmail("desk@nook.test").SaveX(ctx)
	c.TenantMembership.Create().SetUserID(desk.ID).SetTenantID(f.nook.ID).SetRoles([]string{"superuser", "admin"}).
		SetStatus("active").ExecX(ctx)

	if _, _, err := f.start(t, "the-nook"); err != nil {
		t.Fatal(err)
	}
	in := func(u *ent.User) *ent.TenantMembership {
		return c.TenantMembership.Query().Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(f.loft.ID)).OnlyX(ctx)
	}
	if got := in(limited).OutletIds; !slices.Contains(got, f.nookMain.ID.String()) || !slices.Contains(got, busiaID) {
		t.Fatalf("a limited manager gains the moved outlet, got %v", got)
	}
	if got := in(open).OutletIds; len(got) != 0 {
		t.Fatalf("a manager with no limit must stay unlimited, got %v", got)
	}
	if got := in(f.anthony); len(got.OutletIds) != 0 {
		t.Fatalf("an admin must stay tenant-wide, got %v", got.OutletIds)
	}
	if got := in(cook); got.OutletID == nil || *got.OutletID != f.nookMain.ID || !slices.Equal(got.Roles, []string{"cashier"}) {
		t.Fatalf("a joining cashier works the moved outlet with their roles, got %+v", got)
	}
	nookMain := f.nookMain.ID.String()
	if got := in(desk); !slices.Equal(got.Roles, []string{"manager"}) || !slices.Equal(got.OutletIds, []string{nookMain}) ||
		got.OutletID == nil || *got.OutletID != f.nookMain.ID {
		t.Fatalf("the source's superuser joins as manager of the moved outlet only, got %+v", got)
	}
}

func TestStartKeepsTargetIntegration(t *testing.T) {
	ctx := context.Background()
	f := readyNook(t)
	c := f.c
	mine := c.IntegrationConfig.Create().SetTenantID(f.nook.ID).SetName("google").SetDisplayName("Google").
		SetEncryptedCredentials("x").SaveX(ctx)
	slack := c.IntegrationConfig.Create().SetTenantID(f.nook.ID).SetName("slack").SetDisplayName("Slack").
		SetEncryptedCredentials("x").SaveX(ctx)
	c.IntegrationConfig.Create().SetTenantID(f.loft.ID).SetName("google").SetDisplayName("Google").
		SetEncryptedCredentials("y").ExecX(ctx)

	if got := f.run(t).Account.IntegrationsKept; !slices.Equal(got, []string{"google"}) {
		t.Fatalf("dry run kept = %v", got)
	}
	if _, _, err := f.start(t, "the-nook"); err != nil {
		t.Fatal(err)
	}
	if ic := c.IntegrationConfig.GetX(ctx, mine.ID); *ic.TenantID != f.nook.ID {
		t.Fatal("an integration the target has its own of stays with the source")
	}
	if ic := c.IntegrationConfig.GetX(ctx, slack.ID); *ic.TenantID != f.loft.ID {
		t.Fatal("any other integration moves to the target")
	}
}

func TestStartNoHQDomainOutlet(t *testing.T) {
	ctx := context.Background()
	f := readyNook(t)
	f.c.Outlet.UpdateOne(f.nookMain).SetIsHq(false).ExecX(ctx)
	d := f.c.TenantDomain.Create().SetTenantID(f.nook.ID).SetService("ordering").SetHostname("order.thenook.example").SaveX(ctx)
	if _, _, err := f.start(t, "THE-NOOK"); err != nil {
		t.Fatalf("the slug is matched in any case: %v", err)
	}
	if got := f.c.TenantDomain.GetX(ctx, d.ID); got.OutletID == nil || *got.OutletID != f.nookMain.ID {
		t.Fatalf("with no HQ flagged the oldest outlet takes the domain, got %v", got.OutletID)
	}
}
