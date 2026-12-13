package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent/auditlog"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/platform/outbox"
	"github.com/bengobox/auth-api/internal/token"
)

// A platform owner confirms an account's email by hand: the account is verified, the reason is
// audited, auth.user.updated is queued for the other services, and a tenant admin, a missing
// reason or a minted placeholder address are refused.
func TestAdminMarkEmailVerified(t *testing.T) {
	base := resellerTestPostgresDSN()
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_mark_verified_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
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
	ctx := context.Background()
	client.Use(outbox.EmailVerifiedHook()) // as the app registers it
	h := &UserHandler{ent: client, logger: zap.NewNop()}

	fbo := client.User.Create().SetEmail("jacinta@fbo.test").SaveX(ctx)
	phone := client.User.Create().SetEmail("p254700000001@placeholder.local").SaveX(ctx)

	call := func(claims *token.Claims, id uuid.UUID, body string) int {
		r := chi.NewRouter()
		r.Post("/users/{user_id}/mark-email-verified", h.AdminMarkEmailVerified)
		req := httptest.NewRequest(http.MethodPost, "/users/"+id.String()+"/mark-email-verified", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}
	owner := &token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}}
	admin := &token.Claims{TenantID: uuid.NewString(), Roles: []string{"admin"}}
	reason := `{"reason":"confirmed with the holder by phone"}`

	if got := call(admin, fbo.ID, reason); got != http.StatusForbidden {
		t.Errorf("tenant admin: got %d, want 403", got)
	}
	if got := call(owner, fbo.ID, `{}`); got != http.StatusBadRequest {
		t.Errorf("no reason: got %d, want 400", got)
	}
	if got := call(owner, phone.ID, reason); got != http.StatusUnprocessableEntity {
		t.Errorf("placeholder: got %d, want 422", got)
	}
	if got := call(owner, fbo.ID, reason); got != http.StatusOK {
		t.Fatalf("owner: got %d, want 200", got)
	}
	if !client.User.GetX(ctx, fbo.ID).EmailVerified {
		t.Error("account not verified")
	}
	if n := client.AuditLog.Query().Where(auditlog.Action(ActionEmailVerifiedByAdmin), auditlog.ResourceID(fbo.ID.String())).CountX(ctx); n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
	if n := client.OutboxEvent.Query().Where(outboxevent.AggregateID(fbo.ID)).CountX(ctx); n != 1 {
		t.Errorf("outbox events = %d, want 1", n)
	}
}

// The resync re-announces every verified account with a full snapshot (so nothing is blanked
// downstream), skips unverified ones, and is platform-owner only.
func TestAdminResyncEmailVerified(t *testing.T) {
	base := resellerTestPostgresDSN()
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_resync_verified_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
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
	ctx := context.Background()
	h := &UserHandler{ent: client, logger: zap.NewNop()}

	a := client.User.Create().SetEmail("a@resync.test").SetEmailVerified(true).SetProfile(map[string]any{"name": "A", "phone": "+254700000001"}).SaveX(ctx)
	b := client.User.Create().SetEmail("b@resync.test").SetEmailVerified(true).SaveX(ctx)
	c := client.User.Create().SetEmail("c@resync.test").SaveX(ctx)

	call := func(claims *token.Claims) int {
		r := chi.NewRouter()
		r.Post("/users/resync-email-verified", h.AdminResyncEmailVerified)
		req := httptest.NewRequest(http.MethodPost, "/users/resync-email-verified", nil)
		req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := call(&token.Claims{TenantID: uuid.NewString(), Roles: []string{"admin"}}); got != http.StatusForbidden {
		t.Errorf("tenant admin: got %d, want 403", got)
	}
	if got := call(&token.Claims{IsPlatformOwner: true}); got != http.StatusOK {
		t.Fatalf("owner: got %d", got)
	}
	count := func(id uuid.UUID) int {
		return client.OutboxEvent.Query().Where(outboxevent.AggregateID(id), outboxevent.EventType("updated")).CountX(ctx)
	}
	if count(a.ID) != 1 || count(b.ID) != 1 || count(c.ID) != 0 {
		t.Errorf("events a=%d b=%d c=%d, want 1 1 0", count(a.ID), count(b.ID), count(c.ID))
	}
	ev := client.OutboxEvent.Query().Where(outboxevent.AggregateID(a.ID)).OnlyX(ctx)
	for _, want := range []string{`"phone":"+254700000001"`, `"email_verified":true`, `"full_name":"A"`} {
		if !strings.Contains(string(ev.Payload), want) {
			t.Errorf("payload lacks %s", want)
		}
	}
}
