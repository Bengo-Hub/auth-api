package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/auditlog"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
	"github.com/bengobox/auth-api/internal/token"
)

func mergeRequest(t *testing.T, method, sourceID, path string, body any, params map[string]string, claims *token.Claims) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, "/api/v1/admin/tenants/"+sourceID+path, &buf)
	all := map[string]string{"tenant_id": sourceID}
	for k, v := range params {
		all[k] = v
	}
	r = withChiParams(r, all)
	return r.WithContext(authmiddleware.ContextWithClaims(r.Context(), claims))
}

type mergeHandlerFixture struct {
	c          *ent.Client
	h          *AdminHandler
	nook, loft *ent.Tenant
	owner      *token.Claims
}

// newMergeHandlerFixture: the-nook (MAIN HQ, Taka) and urban-loft (exempt from plans), both with
// the same PIN unless pinless.
func newMergeHandlerFixture(t *testing.T, pinless bool) *mergeHandlerFixture {
	t.Helper()
	c := newResellerTestClient(t)
	ctx := context.Background()
	pin := "P051234567X"
	nc := c.Tenant.Create().SetName("The Nook").SetSlug("the-nook")
	if !pinless {
		nc.SetTaxPin(pin)
	}
	f := &mergeHandlerFixture{c: c, nook: nc.SaveX(ctx), owner: &token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}}}
	f.owner.Subject = "owner-1"
	f.loft = c.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SetTaxPin(pin).SetSubscriptionExempt(true).SaveX(ctx)
	c.Outlet.Create().SetTenantID(f.nook.ID).SetCode("MAIN").SetName("Main / HQ").SetIsHq(true).ExecX(ctx)
	c.Outlet.Create().SetTenantID(f.loft.ID).SetCode("BUSIA").SetName("Busia").SetIsHq(true).ExecX(ctx)
	taka := c.User.Create().SetEmail("taka@nook.test").SaveX(ctx)
	c.TenantMembership.Create().SetUserID(taka.ID).SetTenantID(f.nook.ID).SetRoles([]string{"superuser"}).SetStatus("active").ExecX(ctx)
	f.h = &AdminHandler{ent: c, logger: zap.NewNop(), auditor: audit.New(c, zap.NewNop())}
	f.h.SetTenantMerges(tenantmerge.New(c, nil, f.h.MergeRoleRanker()))
	return f
}

func (f *mergeHandlerFixture) start(t *testing.T, confirm string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.h.StartTenantMerge(w, mergeRequest(t, http.MethodPost, f.nook.ID.String(), "/merge",
		map[string]any{"into": "urban-loft", "services": []string{"treasury"}, "confirm_slug": confirm}, nil, f.owner))
	return w
}

func TestTenantMergeEndpointsNeedPlatformOwner(t *testing.T) {
	h := &AdminHandler{logger: zap.NewNop()}
	id := "00000000-0000-0000-0000-000000000001"
	admin := &token.Claims{Roles: []string{"superuser"}}
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"start": h.StartTenantMerge, "status": h.GetTenantMerge, "retry": h.RetryTenantMerge,
	} {
		w := httptest.NewRecorder()
		call(w, mergeRequest(t, http.MethodPost, id, "/merge", map[string]any{}, map[string]string{"merge_id": id}, admin))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403", name, w.Code)
		}
	}
}

func TestStartTenantMergeBlocked(t *testing.T) {
	f := newMergeHandlerFixture(t, true)
	w := f.start(t, "the-nook")
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	var body struct {
		Code    string `json:"code"`
		Details struct {
			Report tenantmerge.Report `json:"report"`
		} `json:"details"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Code != "merge_blocked" || len(body.Details.Report.Blockers) == 0 ||
		body.Details.Report.Blockers[0].Code != tenantmerge.BlockTaxPINMissing {
		t.Fatalf("body = %s", w.Body.String())
	}
}

func TestTenantMergeRun(t *testing.T) {
	ctx := context.Background()
	f := newMergeHandlerFixture(t, false)
	if w := f.start(t, "urban-loft"); w.Code != http.StatusBadRequest {
		t.Fatalf("a mistyped confirmation: status = %d", w.Code)
	}

	w := f.start(t, "the-nook")
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	var started struct {
		Merge  ent.TenantMerge    `json:"merge"`
		Report tenantmerge.Report `json:"report"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.Merge.Status != "waiting_services" || len(started.Report.Outlets) != 1 {
		t.Fatalf("started = %s", w.Body.String())
	}
	mergeID := started.Merge.ID.String()

	// The tenant event carries merged_into; the audit row holds no PIN.
	ev := f.c.OutboxEvent.Query().Where(outboxevent.AggregateID(f.nook.ID), outboxevent.AggregateType("auth.tenant"),
		outboxevent.EventType("updated")).OnlyX(ctx)
	var tenantEvent struct {
		Payload map[string]any `json:"payload"`
	}
	_ = json.Unmarshal(ev.Payload, &tenantEvent)
	if tenantEvent.Payload["status"] != "merged" || tenantEvent.Payload["merged_into"] != f.loft.ID.String() {
		t.Fatalf("tenant event = %v", tenantEvent.Payload)
	}
	row := f.c.AuditLog.Query().Where(auditlog.Action("auth.tenant_merge.started")).OnlyX(ctx)
	if row.Context["merge_id"] != mergeID {
		t.Fatalf("audit = %v", row.Context)
	}

	status := func() ent.TenantMerge {
		w := httptest.NewRecorder()
		f.h.GetTenantMerge(w, mergeRequest(t, http.MethodGet, f.nook.ID.String(), "/merge", nil, nil, f.owner))
		if w.Code != http.StatusOK {
			t.Fatalf("status: %d %s", w.Code, w.Body.String())
		}
		var m ent.TenantMerge
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	if m := status(); m.ID.String() != mergeID {
		t.Fatalf("status returned %s", m.ID)
	}

	retry := func(source, id, service string) int {
		w := httptest.NewRecorder()
		f.h.RetryTenantMerge(w, mergeRequest(t, http.MethodPost, source, "/merge/"+id+"/retry?service="+service, nil,
			map[string]string{"merge_id": id}, f.owner))
		return w.Code
	}
	if code := retry(f.nook.ID.String(), mergeID, "subscriptions"); code != http.StatusConflict {
		t.Fatalf("retrying a pending step: %d", code)
	}
	if err := f.h.tenantMerges.RecordResult(ctx, started.Merge.ID, "subscriptions", false, 0, "no plan"); err != nil {
		t.Fatal(err)
	}
	if m := status(); m.Status != "needs_attention" {
		t.Fatalf("after a failure: %s", m.Status)
	}
	if code := retry(f.loft.ID.String(), mergeID, "subscriptions"); code != http.StatusNotFound {
		t.Fatalf("a merge of another business: %d", code)
	}
	if code := retry(f.nook.ID.String(), mergeID, "subscriptions"); code != http.StatusAccepted {
		t.Fatalf("retry: %d", code)
	}
	if m := status(); m.Status != "waiting_services" || m.Steps["subscriptions"].Attempts != 2 {
		t.Fatalf("after retry: %s %+v", m.Status, m.Steps["subscriptions"])
	}
	if n := f.c.AuditLog.Query().Where(auditlog.Action("auth.tenant_merge.retried")).CountX(ctx); n != 1 {
		t.Fatalf("retried audit rows = %d", n)
	}

	// The merged business's public lookup points to where it went.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/by-slug/the-nook", nil)
	r = withChiParams(r, map[string]string{"slug": "the-nook"})
	lw := httptest.NewRecorder()
	f.h.GetTenantBySlugPublic(lw, r)
	var pub PublicTenantResponse
	_ = json.Unmarshal(lw.Body.Bytes(), &pub)
	if pub.Status != "merged" || pub.MergedInto == nil || pub.MergedInto.Slug != "urban-loft" ||
		pub.MergedInto.ID != f.loft.ID.String() || pub.MergedInto.OutletCode != "THE-NOOK" {
		t.Fatalf("public lookup = %s", lw.Body.String())
	}
	r = httptest.NewRequest(http.MethodGet, "/api/v1/tenants/by-slug/urban-loft", nil)
	r = withChiParams(r, map[string]string{"slug": "urban-loft"})
	lw = httptest.NewRecorder()
	f.h.GetTenantBySlugPublic(lw, r)
	pub = PublicTenantResponse{}
	_ = json.Unmarshal(lw.Body.Bytes(), &pub)
	if pub.MergedInto != nil {
		t.Fatal("a business that was not merged has no merged_into")
	}
}

func TestMergeJoinRoles(t *testing.T) {
	cases := map[string]struct{ in, want []string }{
		"superuser and admin": {[]string{"superuser", "admin"}, []string{"manager"}},
		"admin and cashier":   {[]string{"cashier", "admin"}, []string{"cashier", "manager"}},
		"already a manager":   {[]string{"manager", "admin"}, []string{"manager"}},
		"floor role":          {[]string{"waiter"}, []string{"waiter"}},
	}
	for name, c := range cases {
		if got := mergeJoinRoles(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
