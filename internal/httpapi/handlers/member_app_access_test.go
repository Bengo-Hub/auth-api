package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/services/access"
)

type fakeAccessLinks struct{ made int }

func (f *fakeAccessLinks) IssueAppAccessLink(_ context.Context, userID uuid.UUID, slug, returnTo string) (string, error) {
	f.made++
	return "https://accounts.example/" + slug + "/" + userID.String() + "?return_to=" + returnTo, nil
}

func TestS2SMemberAppAccess(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	links := &fakeAccessLinks{}
	h := &AdminHandler{ent: client, logger: zap.NewNop(), auditor: audit.New(client, zap.NewNop()), appAccess: links,
		access: access.New(client, func(context.Context, uuid.UUID) ([]string, string, error) { return []string{"pos", "erp"}, "", nil })}
	client.Role.Create().SetRoleCode("waiter").SetName("Waiter").SetScope("pos").ExecX(ctx)
	acme := client.Tenant.Create().SetName("Acme").SetSlug("acme").SaveX(ctx)
	other := client.Tenant.Create().SetName("Other").SetSlug("other").SaveX(ctx)
	person := func(email string, temporary bool, seen *time.Time, roles ...string) *ent.User {
		u := client.User.Create().SetEmail(email).SetStatus("active").SetProfile(map[string]any{"name": email, "must_change_password": temporary}).
			SetNillableLastLoginAt(seen).SaveX(ctx)
		client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(acme.ID).SetRoles(roles).SetStatus("active").ExecX(ctx)
		return u
	}
	ask := func(u *ent.User, body string) (int, AppAccess, string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.S2SMemberAppAccess(w, withChiParams(r, map[string]string{"tenant_id": acme.ID.String(), "user_id": u.ID.String()}))
		var got AppAccess
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got, w.Body.String()
	}
	const plain = `{"service":"erp","return_to":"https://erp.codevertexafrica.com/acme/ess"}`
	with := func(email string) string {
		return `{"service":"erp","return_to":"https://erp.codevertexafrica.com/acme/ess","email":"` + email + `"}`
	}
	yesterday := time.Now().Add(-24 * time.Hour)

	// A till login nobody ever signed in with: the app is added to the ones it has, and there is a link.
	ann := person("ann@mail.test", true, nil, "waiter")
	code, got, body := ask(ann, plain)
	if code != http.StatusOK || got.Claimed || got.Email != "ann@mail.test" || !strings.Contains(got.SetPasswordURL, "return_to=https://erp.") || got.ExpiresAt == nil {
		t.Fatalf("new login = %d %s", code, body)
	}
	m := client.TenantMembership.Query().Where(tenantmembership.UserID(ann.ID)).OnlyX(ctx)
	if strings.Join(m.Services, ",") != "erp,pos" {
		t.Errorf("apps = %v, want the till and the ERP", m.Services)
	}

	// HR corrects its address, but not to one somebody else has.
	if code, got, body = ask(ann, with("Ann.New@mail.test")); code != http.StatusOK || got.Email != "ann.new@mail.test" {
		t.Errorf("new address = %d %s", code, body)
	}
	ben := person("ben@mail.test", false, &yesterday, "waiter")
	if code, _, body = ask(ann, with("ben@mail.test")); code != http.StatusConflict || !strings.Contains(body, "email_taken") {
		t.Errorf("an address in use = %d %s", code, body)
	}

	// Somebody who signs in already keeps their address and password.
	made := links.made
	if code, got, body = ask(ben, with("else@mail.test")); code != http.StatusOK || !got.Claimed || got.SetPasswordURL != "" || got.Email != "ben@mail.test" {
		t.Errorf("a used account = %d %s", code, body)
	}
	// An administrator gets no link from a service, used or not.
	if code, got, body = ask(person("boss@mail.test", true, nil, "admin"), plain); code != http.StatusOK || got.SetPasswordURL != "" {
		t.Errorf("an administrator = %d %s", code, body)
	}
	if links.made != made {
		t.Errorf("%d links too many", links.made-made)
	}

	// A login of two companies: neither may redirect it.
	cat := person("cat@mail.test", true, nil, "waiter")
	client.TenantMembership.Create().SetUserID(cat.ID).SetTenantID(other.ID).SetRoles([]string{"waiter"}).SetStatus("active").ExecX(ctx)
	if code, _, body = ask(cat, with("cat.new@mail.test")); code != http.StatusConflict || !strings.Contains(body, "shared_account") {
		t.Errorf("a shared account = %d %s", code, body)
	}

	client.TenantMembership.Update().Where(tenantmembership.UserID(cat.ID), tenantmembership.TenantID(acme.ID)).SetStatus("suspended").ExecX(ctx)
	if code, _, _ = ask(cat, plain); code != http.StatusConflict {
		t.Errorf("a suspended member = %d", code)
	}
	stranger := client.User.Create().SetEmail("stranger@mail.test").SetStatus("active").SaveX(ctx)
	if code, _, _ = ask(stranger, plain); code != http.StatusNotFound {
		t.Errorf("no member = %d", code)
	}
	for _, bad := range []string{`{"service":"erp"}`, `{"return_to":"https://erp.codevertexafrica.com/x"}`, `{"service":"erp","return_to":"https://evil.example/"}`, `{"service":"erp","return_to":"/dashboard"}`, with("no address")} {
		if code, _, _ = ask(ann, bad); code != http.StatusBadRequest {
			t.Errorf("%s = %d", bad, code)
		}
	}
}
