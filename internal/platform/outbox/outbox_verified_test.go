package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
)

func verifiedTestClient(t *testing.T) *ent.Client {
	t.Helper()
	base := os.Getenv("TEST_POSTGRES_URL")
	if base == "" {
		base = "postgres://postgres:postgres@localhost:5432/auth?sslmode=disable"
	}
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_outbox_verified_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := setup.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = setup.Exec("DROP SCHEMA " + schema + " CASCADE"); _ = setup.Close() })
	dsn := base + "&search_path=" + schema
	if !strings.Contains(base, "?") {
		dsn = base + "?search_path=" + schema
	}
	client := enttest.Open(t, "postgres", dsn)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// userEvents is every auth.user.updated/created payload's data queued for one user.
func userEvents(t *testing.T, client *ent.Client, userID uuid.UUID, eventType string) []map[string]any {
	t.Helper()
	rows := client.OutboxEvent.Query().Where(outboxevent.AggregateID(userID), outboxevent.EventType(eventType)).AllX(context.Background())
	var out []map[string]any
	for _, r := range rows {
		var env map[string]any
		if err := json.Unmarshal(r.Payload, &env); err != nil {
			t.Fatal(err)
		}
		data, _ := env["payload"].(map[string]any)
		out = append(out, data)
	}
	return out
}

// Every auth.user created and updated event says whether the email is verified, read from the
// account when the caller left it out: notifications stored "unverified" for verified accounts
// whose events did not say (Google sign-ups, the admin user edit), and its email gate then held
// their mail back (Jamhuri greeting, 12 Dec 2026).
func TestUserEventsCarryEmailVerified(t *testing.T) {
	client := verifiedTestClient(t)
	ctx := context.Background()
	u := client.User.Create().SetEmail("tracey@hadia.test").SetEmailVerified(true).SaveX(ctx)

	if err := Write(ctx, client, uuid.Nil, "auth.user", u.ID, "updated", "", map[string]any{"user_id": u.ID.String(), "email": u.Email}); err != nil {
		t.Fatal(err)
	}
	if err := Write(ctx, client, uuid.Nil, "auth.user", u.ID, "created", "", map[string]any{"user_id": u.ID.String()}); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"updated", "created"} {
		evs := userEvents(t, client, u.ID, typ)
		if len(evs) != 1 || evs[0]["email_verified"] != true {
			t.Errorf("%s event: %v, want email_verified true", typ, evs)
		}
	}
	// A caller's own value is kept, and other aggregates are untouched.
	other := uuid.New()
	if err := Write(ctx, client, uuid.Nil, "auth.tenant", other, "updated", "", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if evs := userEvents(t, client, other, "updated"); len(evs) != 1 || evs[0]["email_verified"] != nil {
		t.Errorf("tenant event gained email_verified: %v", evs)
	}
}

// A change of the verified flag is announced whichever code path made it, also one that writes no
// event of its own (a Google sign-in confirming an existing account's email), and also inside a
// transaction. Saving the same value again announces nothing.
func TestEmailVerifiedChangeIsAlwaysAnnounced(t *testing.T) {
	client := verifiedTestClient(t)
	client.Use(EmailVerifiedHook())
	ctx := context.Background()
	tenantID := uuid.New()
	u := client.User.Create().SetEmail("jacinta@fbo.test").SetPrimaryTenantID(tenantID.String()).SaveX(ctx)

	client.User.UpdateOneID(u.ID).SetEmailVerified(true).ExecX(ctx)
	evs := userEvents(t, client, u.ID, "updated")
	if len(evs) != 1 || evs[0]["email_verified"] != true || evs[0]["email"] != "jacinta@fbo.test" || evs[0]["tenant_id"] != tenantID.String() {
		t.Fatalf("after verifying: %v", evs)
	}

	client.User.UpdateOneID(u.ID).SetEmailVerified(true).ExecX(ctx)
	if evs := userEvents(t, client, u.ID, "updated"); len(evs) != 1 {
		t.Errorf("unchanged flag announced again: %d events", len(evs))
	}

	tx, err := client.Tx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx.User.UpdateOneID(u.ID).SetEmailVerified(false).ExecX(ctx)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	evs = userEvents(t, client, u.ID, "updated")
	if len(evs) != 2 || evs[1]["email_verified"] != false {
		t.Errorf("after un-verifying in a transaction: %v", evs)
	}
}

// Registered on the whole client, the hook must let every other entity's update through: on
// 13 Dec 2026 a whole-client registration made each session revoke and OAuth code exchange fail
// with "unexpected mutation type ... expect *ent.UserMutation". Needs no database.
func TestEmailVerifiedHookPassesOtherEntities(t *testing.T) {
	client := ent.NewClient()
	reached := 0
	next := ent.MutateFunc(func(context.Context, ent.Mutation) (ent.Value, error) {
		reached++
		return nil, nil
	})
	mutator := EmailVerifiedHook()(next)
	for _, m := range []ent.Mutation{
		client.Session.Update().Mutation(),
		client.Session.UpdateOneID(uuid.New()).Mutation(),
		client.AuthorizationCode.Update().Mutation(),
		client.AuthorizationCode.UpdateOneID(uuid.New()).Mutation(),
	} {
		if _, err := mutator.Mutate(context.Background(), m); err != nil {
			t.Fatalf("%s %s: %v", m.Type(), m.Op(), err)
		}
	}
	if reached != 4 {
		t.Errorf("next reached %d times, want 4", reached)
	}
}
