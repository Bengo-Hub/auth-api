package members

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	"github.com/bengobox/auth-api/internal/ent/session"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
)

func testClient(t *testing.T) *ent.Client {
	t.Helper()
	base := os.Getenv("TEST_POSTGRES_URL")
	if base == "" {
		base = "postgres://postgres:postgres@localhost:5432/auth?sslmode=disable"
	}
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_members_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := setup.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = setup.Exec("DROP SCHEMA " + schema + " CASCADE"); _ = setup.Close() })
	client := enttest.Open(t, "postgres", base+"&search_path="+schema)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type fixture struct {
	t *testing.T
	c *ent.Client
	e *Employment
}

func (f fixture) tenant(slug string) uuid.UUID {
	return f.c.Tenant.Create().SetName(slug).SetSlug(slug + "-" + uuid.NewString()[:6]).SetStatus("active").SaveX(context.Background()).ID
}

func (f fixture) person(status string) uuid.UUID {
	return f.c.User.Create().SetEmail(uuid.NewString()[:8] + "@example.test").SetStatus(status).SaveX(context.Background()).ID
}

func (f fixture) join(user, tenant uuid.UUID, status string, roles ...string) {
	ctx := context.Background()
	f.c.TenantMembership.Create().SetUserID(user).SetTenantID(tenant).SetRoles(roles).SetStatus(status).ExecX(ctx)
	f.c.Session.Create().SetUserID(user).SetTenantID(tenant).SetClientID("pos").SetStatus("active").
		SetRefreshTokenHash(uuid.NewString()).SetExpiresAt(time.Now().Add(time.Hour)).ExecX(ctx)
}

func (f fixture) apply(tenant, user uuid.UUID, left bool, want string) {
	f.t.Helper()
	got, err := f.e.Apply(context.Background(), tenant, user, left)
	if err != nil || got != want {
		f.t.Fatalf("Apply(left=%v) = %q, %v; want %q", left, got, err, want)
	}
}

func (f fixture) check(tenant, user uuid.UUID, membership, account string, openSessions int) {
	f.t.Helper()
	ctx := context.Background()
	m := f.c.TenantMembership.Query().Where(tenantmembership.UserID(user), tenantmembership.TenantID(tenant)).OnlyX(ctx)
	u := f.c.User.GetX(ctx, user)
	open := f.c.Session.Query().Where(session.UserID(user), session.TenantID(tenant), session.StatusEQ("active")).CountX(ctx)
	if m.Status != membership || u.Status != account || open != openSessions {
		f.t.Fatalf("membership %q account %q sessions %d; want %q %q %d", m.Status, u.Status, open, membership, account, openSessions)
	}
}

func (f fixture) events(user uuid.UUID, kind string) int {
	return f.c.OutboxEvent.Query().Where(outboxevent.AggregateID(user), outboxevent.EventType(kind)).CountX(context.Background())
}

// Someone who works in one company only: the whole account closes, every service is told once, and
// taking the person back opens it again.
func TestExitClosesAndRehireReopensTheLogin(t *testing.T) {
	f := fixture{t: t, c: testClient(t)}
	f.e = NewEmployment(f.c, zap.NewNop())
	shop, cook := f.tenant("shop"), f.person("active")
	f.join(cook, shop, "active", "kitchen")

	f.apply(shop, cook, true, OutcomeClosed)
	f.check(shop, cook, StatusExited, "inactive", 0)
	f.apply(shop, cook, true, OutcomeUnchanged)
	if n := f.events(cook, "deactivated"); n != 1 {
		t.Fatalf("%d deactivated events, want 1", n)
	}
	f.apply(shop, cook, false, OutcomeReopened)
	f.check(shop, cook, StatusActive, "active", 0)
	if n := f.events(cook, "updated"); n != 1 {
		t.Fatalf("%d updated events, want 1", n)
	}
}

// Someone who also belongs to another company keeps the account and its sessions there.
func TestExitLeavesOtherCompaniesOpen(t *testing.T) {
	f := fixture{t: t, c: testClient(t)}
	f.e = NewEmployment(f.c, zap.NewNop())
	shop, other, waiter := f.tenant("shop"), f.tenant("other"), f.person("active")
	f.join(waiter, shop, "active", "waiter")
	f.join(waiter, other, "active", "waiter")

	f.apply(shop, waiter, true, OutcomeClosed)
	f.check(shop, waiter, StatusExited, "active", 0)
	f.check(other, waiter, StatusActive, "active", 1)
	if n := f.events(waiter, "deactivated"); n != 0 {
		t.Fatalf("%d deactivated events for an account still in use, want 0", n)
	}
}

// The only active admin is never locked out; with a second admin the exit closes the login.
func TestExitKeepsTheOnlyAdmin(t *testing.T) {
	f := fixture{t: t, c: testClient(t)}
	f.e = NewEmployment(f.c, zap.NewNop())
	shop, boss, second := f.tenant("shop"), f.person("active"), f.person("active")
	f.join(boss, shop, "active", "admin")

	f.apply(shop, boss, true, OutcomeLastAdmin)
	f.check(shop, boss, StatusActive, "active", 1)
	f.join(second, shop, "active", "admin")
	f.apply(shop, boss, true, OutcomeClosed)
	f.check(shop, boss, StatusExited, "inactive", 0)
}

// What an admin or the platform closed is not opened by HR, and a person without a login is no error.
func TestRehireOpensOnlyWhatTheExitClosed(t *testing.T) {
	f := fixture{t: t, c: testClient(t)}
	f.e = NewEmployment(f.c, zap.NewNop())
	shop, suspended, banned := f.tenant("shop"), f.person("active"), f.person("suspended")
	f.join(suspended, shop, "suspended", "waiter")
	f.join(banned, shop, "active", "waiter")

	f.apply(shop, suspended, false, OutcomeUnchanged)
	f.check(shop, suspended, "suspended", "active", 1)
	f.apply(shop, banned, true, OutcomeClosed)
	f.apply(shop, banned, false, OutcomeReopened)
	f.check(shop, banned, StatusActive, "suspended", 0)
	f.apply(shop, uuid.New(), true, OutcomeNoMember)
}
