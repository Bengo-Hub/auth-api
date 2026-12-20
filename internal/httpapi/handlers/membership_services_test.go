package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/token"
)

type membershipsFake struct {
	AuthService
	memberships []*ent.TenantMembership
}

func (f *membershipsFake) ListUserTenantMemberships(context.Context, uuid.UUID) ([]*ent.TenantMembership, error) {
	return f.memberships, nil
}

func member(t *ent.Tenant, roles ...string) *ent.TenantMembership {
	if len(roles) == 0 {
		roles = []string{"superuser"}
	}
	return &ent.TenantMembership{TenantID: t.ID, Roles: roles, Status: "active", Edges: ent.TenantMembershipEdges{Tenant: t}}
}

type membershipsReply struct {
	Tenants []struct {
		Slug        string   `json:"slug"`
		Services    []string `json:"services"`
		AllServices bool     `json:"all_services"`
	} `json:"tenants"`
}

func callMemberships(t *testing.T, h *AuthHandler, query string) membershipsReply {
	t.Helper()
	return callMembershipsAs(t, h, query, &token.Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: uuid.NewString()}})
}

func callMembershipsAs(t *testing.T, h *AuthHandler, query string, claims *token.Claims) membershipsReply {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me/memberships"+query, nil)
	req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	rec := httptest.NewRecorder()
	h.MyMemberships(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out membershipsReply
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func switcherFixture() (*AuthHandler, map[string]*ent.Tenant) {
	tenants := map[string]*ent.Tenant{
		"urban-loft": {ID: uuid.New(), Slug: "urban-loft", Name: "Urban Loft", Status: "active"},
		"the-nook":   {ID: uuid.New(), Slug: "the-nook", Name: "The Nook", Status: "active"},
		"codevertex": {ID: uuid.New(), Slug: "codevertex", Name: "Codevertex", Status: "active"},
		"flaky":      {ID: uuid.New(), Slug: "flaky", Name: "Flaky", Status: "active"},
		"closed":     {ID: uuid.New(), Slug: "closed", Name: "Closed", Status: "suspended"},
	}
	tags := map[uuid.UUID][]string{
		tenants["urban-loft"].ID: {"pos", "inventory", "treasury"},
		tenants["the-nook"].ID:   {"treasury"},
		tenants["closed"].ID:     {"pos"},
	}
	tagsOf := func(_ context.Context, id uuid.UUID) ([]string, error) {
		if id == tenants["flaky"].ID {
			return nil, errors.New("subscriptions-api down")
		}
		return tags[id], nil
	}
	fake := &membershipsFake{}
	for _, slug := range []string{"urban-loft", "the-nook", "codevertex", "flaky", "closed"} {
		fake.memberships = append(fake.memberships, member(tenants[slug]))
	}
	h := NewAuthHandler(fake, nil, nil, zap.NewNop(), nil, "test", "", nil)
	h.SetMembershipServices(NewMembershipServices(tagsOf, nil, "test"))
	return h, tenants
}

func slugs(r membershipsReply) []string {
	out := make([]string, 0, len(r.Tenants))
	for _, t := range r.Tenants {
		out = append(out, t.Slug)
	}
	return out
}

func TestMyMembershipsListsServicesPerOrganisation(t *testing.T) {
	h, _ := switcherFixture()
	out := callMemberships(t, h, "")
	got := map[string]int{}
	for i, tn := range out.Tenants {
		got[tn.Slug] = i
	}
	if _, ok := got["closed"]; ok {
		t.Fatal("suspended tenant listed")
	}
	if len(out.Tenants) != 4 {
		t.Fatalf("want 4 organisations, got %v", slugs(out))
	}
	if s := out.Tenants[got["urban-loft"]].Services; len(s) != 3 {
		t.Fatalf("urban-loft services = %v", s)
	}
	if !out.Tenants[got["codevertex"]].AllServices {
		t.Fatal("platform tenant should serve every app")
	}
	if s := out.Tenants[got["flaky"]].Services; s != nil {
		t.Fatalf("unknown services should be null, got %v", s)
	}
}

func TestMyMembershipsServiceFilter(t *testing.T) {
	h, _ := switcherFixture()
	// treasury: both of Taka's organisations, the platform tenant, and the one whose plan
	// could not be read (the app's own sign-in still checks it).
	if got := slugs(callMemberships(t, h, "?service=Treasury")); len(got) != 4 {
		t.Fatalf("treasury filter = %v", got)
	}
	got := slugs(callMemberships(t, h, "?service=pos"))
	for _, s := range got {
		if s == "the-nook" {
			t.Fatalf("the-nook has no pos plan but was listed: %v", got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("pos filter = %v", got)
	}
}

func TestSwitcherListsOnlyOrganisationsThePersonAdministers(t *testing.T) {
	loft := &ent.Tenant{ID: uuid.New(), Slug: "urban-loft", Name: "Urban Loft", Status: "active"}
	nook := &ent.Tenant{ID: uuid.New(), Slug: "the-nook", Name: "The Nook", Status: "active"}
	hadia := &ent.Tenant{ID: uuid.New(), Slug: "hadia", Name: "Hadia", Status: "active"}
	gone := &ent.Tenant{ID: uuid.New(), Slug: "gone", Name: "Gone", Status: "active"}
	left := member(gone, "admin")
	left.Status = "removed"
	fake := &membershipsFake{memberships: []*ent.TenantMembership{
		member(loft, "cashier"), member(nook, "superuser"), member(hadia, "staff"), left,
	}}
	h := NewAuthHandler(fake, nil, nil, zap.NewNop(), nil, "test", "", nil)
	h.SetMembershipServices(NewMembershipServices(nil, nil, "test")) // every tenant serves every app

	signedInto := func(tn *ent.Tenant, platform bool) *token.Claims {
		return &token.Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: uuid.NewString()}, TenantID: tn.ID.String(), IsPlatformOwner: platform}
	}
	// A cashier signed in to urban-loft sees urban-loft (current) and the-nook (superuser there),
	// never hadia where they are plain staff, nor a membership that ended.
	got := slugs(callMembershipsAs(t, h, "?service=pos", signedInto(loft, false)))
	if len(got) != 2 || got[0] != "urban-loft" || got[1] != "the-nook" {
		t.Fatalf("switcher = %v", got)
	}
	// A platform owner sees every active membership.
	if got := slugs(callMembershipsAs(t, h, "?service=pos", signedInto(hadia, true))); len(got) != 3 {
		t.Fatalf("platform switcher = %v", got)
	}
	// Without ?service= (the auth-ui sign-in picker) nothing is filtered by role.
	if got := slugs(callMembershipsAs(t, h, "", signedInto(loft, false))); len(got) != 4 {
		t.Fatalf("picker = %v", got)
	}
}

func TestMyMembershipsNoLookupKeepsOldShape(t *testing.T) {
	h, _ := switcherFixture()
	h.SetMembershipServices(nil)
	out := callMemberships(t, h, "?service=pos")
	if len(out.Tenants) != 4 {
		t.Fatalf("without a lookup every active organisation is kept, got %v", slugs(out))
	}
}

func TestMembershipServicesCachesAndExempts(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	calls := 0
	lookup := NewMembershipServices(func(context.Context, uuid.UUID) ([]string, error) {
		calls++
		return []string{"pos"}, nil
	}, rdb, "ns")
	ctx := context.Background()
	tn := &ent.Tenant{ID: uuid.New(), Slug: "urban-loft"}
	for i := 0; i < 2; i++ {
		tags, all, err := lookup(ctx, tn)
		if err != nil || all || len(tags) != 1 || tags[0] != "pos" {
			t.Fatalf("lookup %d = %v %v %v", i, tags, all, err)
		}
	}
	if calls != 1 {
		t.Fatalf("subscriptions-api called %d times, want 1 (cached)", calls)
	}
	if ttl := mr.TTL("ns:member_services:" + tn.ID.String()); ttl != membershipServicesTTL {
		t.Fatalf("cache ttl = %v", ttl)
	}

	for _, ex := range []*ent.Tenant{
		{ID: uuid.New(), Slug: "demo", IsDemo: true},
		{ID: uuid.New(), Slug: "x", SubscriptionExempt: true},
	} {
		if _, all, _ := lookup(ctx, ex); !all {
			t.Fatalf("%s should serve every app", ex.Slug)
		}
	}
	if _, all, _ := NewMembershipServices(nil, nil, "ns")(ctx, tn); !all {
		t.Fatal("subscriptions off should serve every app")
	}

	failing := NewMembershipServices(func(context.Context, uuid.UUID) ([]string, error) {
		return nil, errors.New("down")
	}, rdb, "ns2")
	if _, _, err := failing(ctx, tn); err == nil {
		t.Fatal("want error")
	}
	if mr.Exists("ns2:member_services:" + tn.ID.String()) {
		t.Fatal("a failed lookup must not be cached")
	}
}

// "*" (a platform-wide app such as notifications or subscriptions) keeps every organisation that
// the switcher's scope allows, whatever its plan, but never one the person only works in as staff.
func TestSwitcherAnyServiceKeepsScope(t *testing.T) {
	h, _ := switcherFixture()
	if got := slugs(callMemberships(t, h, "?service=*")); len(got) != 4 {
		t.Fatalf("any-service filter = %v", got)
	}
	loft := &ent.Tenant{ID: uuid.New(), Slug: "urban-loft", Name: "Urban Loft", Status: "active"}
	hadia := &ent.Tenant{ID: uuid.New(), Slug: "hadia", Name: "Hadia", Status: "active"}
	fake := &membershipsFake{memberships: []*ent.TenantMembership{member(loft, "owner"), member(hadia, "staff")}}
	h2 := NewAuthHandler(fake, nil, nil, zap.NewNop(), nil, "test", "", nil)
	h2.SetMembershipServices(NewMembershipServices(func(context.Context, uuid.UUID) ([]string, error) { return []string{}, nil }, nil, "test"))
	claims := &token.Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: uuid.NewString()}, TenantID: loft.ID.String()}
	if got := slugs(callMembershipsAs(t, h2, "?service=*", claims)); len(got) != 1 || got[0] != "urban-loft" {
		t.Fatalf("staff membership listed for any-service: %v", got)
	}
}
