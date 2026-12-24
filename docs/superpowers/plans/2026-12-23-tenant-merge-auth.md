# Tenant merge, step 1 (auth-api) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Progress (2026-12-23):** Tasks 1 to 5 built and committed (b880a45, ed724a1, 52ca169, dabfa0c, c0b9fbb, 84329f9, 3eac353), Task 6 docs written. Each schema change also has its versioned SQL file (`20261223120000_add_tenant_merges.sql`, `20261223130000_tenant_domain_outlet.sql`) with `atlas.sum` hashed over the LF copies.

**Goal:** Give auth-api the merge record and its state rules, a read-only dry run the platform owner can call, outlet-level brand and sender in `metadata.brand` with one resolver, and an optional outlet on tenant domains.

**Architecture:** A new `internal/modules/tenantmerge` package holds the `tenant_merges` state rules and the dry run, which only reads auth's own tables plus the target's plan from subscriptions-api. A new `internal/services/outletbrand` package validates `metadata.brand` and resolves the effective brand (outlet value, else tenant value) at read time; the outlet handler, outlet events, the domains resolver and the public tenant lookup all call it. `tenant_domains` gains a nullable `outlet_id` so a hostname resolves to (tenant, outlet).

**Tech Stack:** Go, chi, Ent (Postgres, `Schema.Create` migrations in `internal/database/postgres.go`), zap, the shared outbox (`internal/modules/outbox`).

**Spec:** `docs/superpowers/specs/2026-12-19-tenant-merge-design.md`, sections "Goals", "Owner decisions (2026-12-19)" and "Update 2026-12-23". The account move itself (outlets, memberships, apps, S marked merged, the `auth.tenant.merge.requested` event and the result consumer) is the next auth plan; this one stops at the dry run.

## Global Constraints

- Only a platform owner reaches the dry run: `requirePlatformOwner(r)` (claims.IsPlatformOwner). A service key is not enough.
- The dry run writes nothing to tenant data. The only write is one audit row, action `auth.tenant_merge.previewed`.
- Blockers, from the spec: S equals T; S or T is a demo tenant (`is_demo`); S already merged or a merge of S is open; either tenant has no tax PIN; the two PINs differ; T's plan has no room for S's outlets. An exempt T (`subscription_exempt`) is allowed.
- The tax PIN never appears in a response, log or audit row: the report says only `on_file` or `missing` and whether they match.
- A person in both tenants keeps T's roles; the report flags each one whose rank in T is lower than in S. Rank is `businessAdminRank(roles, platformStaff)` from `admin_billing_contact.go` (owner 2, admin 1, none 0), never a second ranking.
- Brand fields: `name`, `logo_url`, `colors` (`primary`, `secondary`, `accent`), `website`, `contact_email`, `contact_phone`, `sender`. `sender` is `inherit` (default) or `own`.
- Anything an outlet does not set is inherited from its tenant at read time, never copied.
- No hard-coded config, no duplicate logic: reuse `imageutil.ValidateAndCompressLogoURL`, `outbox.Write`, `withOutletContacts`, the domains cache.
- Docs and comments carry no section signs, long dashes or AI-style asides.

## Review Focus

1. An outlet update that sends `metadata` without a `brand` key must keep the stored brand (the whole-map replace already bit `facility_type` and the map pin). Sending `"brand": null` clears it. Test in Task 4.
2. Tax PINs typed with spaces or in lower case (`p051 234 567x`) must match the same PIN stored upper case; a PIN kept only in older tenants' `metadata.kra_pin` or `metadata.tax_pin` counts as on file. Test in Task 2.
3. A target that has itself been merged into a third tenant must block (`target_merged`), or The Nook would land on a tenant nobody signs into. Test in Task 2.
4. A subscriptions-api failure during the plan check must show as the blocker `plan_unverified`, never as room (the outlet create path fails open; a merge must not). Test in Task 2.
5. A domain created with an `outlet_id` from another tenant must be refused (`ErrOutletNotFound`, 404), so one tenant cannot brand its host with another's outlet. Test in Task 5.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/ent/schema/tenantmerge.go` (new) | `tenant_merges` table |
| `internal/modules/tenantmerge/mergestate/state.go` (new) | merge and service statuses, allowed transitions (a leaf package with no ent import, because the schema's `steps` field uses its `StepState` type) |
| `internal/modules/tenantmerge/report.go` (new) | dry-run report types and blocker codes |
| `internal/modules/tenantmerge/taxpin.go` (new) | reading and comparing a tenant's tax PIN |
| `internal/modules/tenantmerge/dryrun.go` (new) | `Service.DryRun` |
| `internal/httpapi/handlers/tenant_merge.go` (new) | `AdminHandler.PreviewTenantMerge`, the role ranker adapter |
| `internal/services/outletbrand/brand.go` (new) | `Validate`, `KeepStored`, `Effective` |
| `internal/httpapi/handlers/outlet_handler.go` | brand validation on create and update, brand in events and responses |
| `internal/ent/schema/tenantdomain.go`, `internal/services/domains/service.go`, `internal/httpapi/handlers/domain_handler.go` | `outlet_id` on domains, resolution with outlet and brand |
| `internal/httpapi/handlers/admin_handler.go` | `?outlet=` on the public tenant lookup |
| `internal/httpapi/router.go`, `internal/app/app.go` | route and wiring |
| `docs/integrations.md`, `docs/architecture.md` | events and the merge record |

---

### Task 1: `tenant_merges` record and its state rules

**Files:**
- Create: `internal/ent/schema/tenantmerge.go`, `internal/modules/tenantmerge/mergestate/state.go`
- Test: `internal/modules/tenantmerge/mergestate/state_test.go`

**Interfaces:**
- Produces: ent `TenantMerge` with fields `id` (UUID, default new), `source_tenant_id` (UUID), `target_tenant_id` (UUID), `status` (string, default `requested`), `services` (JSON `[]string`, the ticked history moves), `outlet_map` (JSON `map[string]string`, S outlet id to O id, optional), `report` (JSON `map[string]any`, the dry run at confirm, optional), `steps` (JSON `map[string]StepState`, optional), `requested_by` (string), `last_error` (string, optional), `created_at`, `updated_at`, `completed_at` (optional, nillable). Indexes on `source_tenant_id`, `target_tenant_id`, `status`.
- Produces in `mergestate`:
  - `type Status string` with `StatusRequested = "requested"`, `StatusMovingAccount = "moving_account"`, `StatusWaitingServices = "waiting_services"`, `StatusCompleted = "completed"`, `StatusNeedsAttention = "needs_attention"`, `StatusCancelled = "cancelled"`.
  - `type StepStatus string` with `StepPending`, `StepRunning`, `StepDone`, `StepFailed` (values `pending`, `running`, `done`, `failed`).
  - `type StepState struct { Status StepStatus; Attempts int; LastError string; UpdatedAt time.Time }` with JSON tags `status`, `attempts`, `last_error,omitempty`, `updated_at`.
  - `func CanMove(from, to Status) bool`
  - `func (s Status) Open() bool` (true for every status but completed and cancelled)
  - `func Overall(steps map[string]StepState) Status` (waiting_services while any step is pending or running, needs_attention when none is and any failed, completed when all are done or there are none)

- [ ] **Step 1: Write the failing test**

```go
func TestCanMove(t *testing.T) {
	ok := [][2]Status{
		{StatusRequested, StatusMovingAccount}, {StatusRequested, StatusCancelled},
		{StatusMovingAccount, StatusWaitingServices}, {StatusMovingAccount, StatusNeedsAttention},
		{StatusWaitingServices, StatusCompleted}, {StatusWaitingServices, StatusNeedsAttention},
		{StatusNeedsAttention, StatusWaitingServices}, {StatusNeedsAttention, StatusMovingAccount},
	}
	for _, p := range ok {
		if !CanMove(p[0], p[1]) { t.Errorf("%s -> %s should be allowed", p[0], p[1]) }
	}
	bad := [][2]Status{
		{StatusCompleted, StatusWaitingServices}, {StatusCancelled, StatusRequested},
		{StatusMovingAccount, StatusCancelled}, {StatusWaitingServices, StatusRequested},
		{StatusRequested, StatusCompleted},
	}
	for _, p := range bad {
		if CanMove(p[0], p[1]) { t.Errorf("%s -> %s should be refused", p[0], p[1]) }
	}
}

func TestOverall(t *testing.T) {
	st := func(s ...StepStatus) map[string]StepState { /* name each "s0", "s1", ... */ }
	cases := []struct{ in map[string]StepState; want Status }{
		{nil, StatusCompleted},
		{st(StepDone, StepDone), StatusCompleted},
		{st(StepDone, StepRunning), StatusWaitingServices},
		{st(StepFailed, StepPending), StatusWaitingServices},
		{st(StepFailed, StepDone), StatusNeedsAttention},
	}
	// assert Overall(c.in) == c.want for each
}

func TestOpen(t *testing.T) {
	// requested, moving_account, waiting_services, needs_attention are open; completed, cancelled are not
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `go test ./internal/modules/tenantmerge/mergestate/ -run 'TestCanMove|TestOverall|TestOpen' -v`
Expected: FAIL, package does not compile (`CanMove` undefined).

- [ ] **Step 3: Write the schema and `state.go`**

Schema comment says what the record is for (one merge of S into T, resumable, fix forward, never deleted). `CanMove` is a lookup in a `map[Status][]Status` built from the allowed pairs above. Then run `go generate ./internal/ent` and confirm only `tenantmerge` files and the shared ent files changed.

- [ ] **Step 4: Run the tests and `go vet`**

Run: `go test ./internal/modules/tenantmerge/ -v && go vet ./internal/modules/tenantmerge/ ./internal/ent/...`
Expected: PASS, no vet output.

- [ ] **Step 5: Commit**

```bash
git add internal/ent internal/modules/tenantmerge
git commit -m "feat(merge): tenant_merges record and its state rules"
```

---

### Task 2: the dry run

**Files:**
- Create: `internal/modules/tenantmerge/report.go`, `taxpin.go`, `dryrun.go`
- Test: `internal/modules/tenantmerge/taxpin_test.go`, `dryrun_test.go` (Postgres, skips when local Postgres is down; helper `openMergeDB(t)` copies `openDomainsDB` in `internal/services/domains/downgrade_test.go` with schema `ent_test_tenant_merge`)

**Interfaces:**
- Consumes: Task 4's `outletbrand.FromTenant(t *ent.Tenant) Brand` for each moved outlet's planned brand (the `outletbrand` package was written and committed before this task, 52ca169, so the dry run does not read the tenant brand a second way); Task 1 (`TenantMerge`, `mergestate.Status.Open`, `mergestate.StatusCompleted`); `*subscription.TenantSubscription` (`Limits["max_outlets"]`, `ActiveProducts`, `PlanCode`) from `internal/clients/subscription`.
- Produces:
  - `func TaxPIN(t *ent.Tenant) string` (column `tax_pin`, else `metadata.kra_pin`, else `metadata.tax_pin`; upper case, all spaces removed; empty when none)
  - `type SubscriptionLookup interface { GetTenantSubscription(ctx context.Context, tenantID uuid.UUID) (*subscription.TenantSubscription, error) }`
  - `type RoleRanker interface { Rank(roles []string, platformStaff bool) int; PlatformStaff(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) }`
  - `func New(client *ent.Client, subs SubscriptionLookup, roles RoleRanker) *Service`
  - `func (s *Service) DryRun(ctx context.Context, sourceID, targetID uuid.UUID, ticked []string) (*Report, error)`; returns `ErrTenantNotFound` when either tenant is missing, `ErrUnknownService` for a ticked name outside `HistoryServices`
  - `var HistoryServices = []string{"pos", "inventory", "treasury", "ordering", "logistics", "marketflow", "notifications", "erp", "projects"}`
  - `Report` (JSON): `source`, `target` (`TenantRef{ID, Slug, Name}`), `outlets []OutletMove`, `people []PersonMove`, `account AccountCounts`, `plan PlanCheck`, `tax_pin TaxPINCheck`, `services []ServiceScope`, `blockers []Blocker`, `can_merge bool`
  - `OutletMove{SourceOutletID, SourceCode, Code, Name, CodeChanged bool, Sender string, Brand outletbrand.Brand}` (the account move writes `Brand.Map()` into the new outlet's `metadata.brand`)
  - `PersonMove` also carries `Email` (from the user row) so the owner sees who each line is
  - `PersonMove{UserID, Action ("join" | "gain_outlet"), SourceRoles, TargetRoles []string, RoleLower bool}`
  - `AccountCounts{Apps, OAuthClients, IntegrationConfigs, Domains int}`
  - `PlanCheck{PlanCode string, Exempt bool, Limit int, TargetOutlets int, Adding int, Room bool}`
  - `TaxPINCheck{Source, Target string ("on_file" | "missing"), Match bool}`
  - `ServiceScope{Name string, Subscribed bool, Ticked bool, Rows *int}` (`Rows` stays nil until that service's own merge handler answers; later plans fill it)
  - `Blocker{Code, Message string}` with codes `same_tenant`, `demo_tenant`, `source_merged`, `target_merged`, `merge_open`, `tax_pin_missing`, `tax_pin_differs`, `plan_no_room`, `plan_unverified`

Rules the tests pin:
- **Outlet codes.** An S outlet keeps its code unless T already has it or the code is `MAIN`; then the code is the S slug upper-cased (`THE-NOOK`), then `THE-NOOK-2`, `-3` until free in T. An HQ outlet of S is named after S (`The Nook`); others keep their name. Every S outlet gets `Sender: "own"` and a brand taken from S's tenant row (name, logo_url, brand_colors, website, contact_email, contact_phone; empty fields left out), because the owner said The Nook never sends as Urban Loft.
- **People.** Active S memberships only. `join` when the user has no T membership, `gain_outlet` when they do. `RoleLower` when `Rank(T roles) < Rank(S roles)` with the user's platform-staff flag from `PlatformStaff` (only users holding a super role are looked up).
- **Merged and open.** `source_merged` when S's status is `merged` or a completed merge has S as source; `target_merged` likewise for T; `merge_open` when any open merge has S as source or target.
- **Plan.** Exempt T has room. Otherwise `Limit = Limits["max_outlets"]` (0 or absent means no limit, room), `Room = TargetOutlets + Adding <= Limit`. A lookup error or a nil subscription gives `plan_unverified`.
- **Services.** One `ServiceScope` per `HistoryServices` entry, `Subscribed` when S's `ActiveProducts` holds it (a nil subscription leaves all false), `Ticked` from the request.
- `CanMerge` is true only when `Blockers` is empty.

- [ ] **Step 1: Write the failing tests**

```go
func TestTaxPINNormalisesAndFallsBack(t *testing.T) {
	pin := func(col *string, md map[string]any) string { return TaxPIN(&ent.Tenant{TaxPin: col, Metadata: md}) }
	s := func(v string) *string { return &v }
	if got := pin(s(" p051 234 567x "), nil); got != "P051234567X" { t.Fatalf("got %q", got) }
	if got := pin(nil, map[string]any{"kra_pin": "P051234567X"}); got != "P051234567X" { t.Fatalf("got %q", got) }
	if got := pin(s(""), map[string]any{"tax_pin": "a1"}); got != "A1" { t.Fatalf("got %q", got) }
	if got := pin(nil, nil); got != "" { t.Fatalf("got %q", got) }
}
```

`dryrun_test.go`, each building S and T with outlets, memberships and a fake `SubscriptionLookup` and `RoleRanker` (the fake ranks `superuser` 2, `admin` 1):

- `TestDryRunNookIntoUrbanLoft`: S `the-nook` (no PIN, outlet MAIN HQ "Main / HQ", Taka superuser, Anthony admin), T `urban-loft` (PIN on file, outlet BUSIA, Taka admin, Anthony admin, plan limit 5). Asserts: one outlet, `Code == "THE-NOOK"`, `CodeChanged`, `Name == "The Nook"`, `Sender == "own"`; people Taka `gain_outlet` with `RoleLower`, Anthony `gain_outlet` without; blocker codes exactly `[tax_pin_missing]`; `CanMerge == false`; `TaxPIN.Source == "missing"`; marshalled report does not contain T's PIN.
- `TestDryRunSamePINCanMerge`: both PINs `P051234567X` (one typed `p051 234567x`) gives no blockers and `CanMerge`.
- `TestDryRunBlocksDifferentPINs`: blocker `tax_pin_differs`.
- `TestDryRunBlocksSameDemoAndMerged`: S == T gives `same_tenant`; T `is_demo` gives `demo_tenant`; T with status `merged` gives `target_merged`; an open merge row with S as source gives `merge_open`.
- `TestDryRunPlanChecks`: T at 5 of 5 gives `plan_no_room`; lookup error gives `plan_unverified`; exempt T at 5 of 5 has room; limit 0 has room.
- `TestDryRunCodeSuffix`: T already holds `THE-NOOK`, so the code is `THE-NOOK-2`.
- `TestDryRunServicesScope`: S products `treasury`, `marketflow`; ticked `treasury`; `pos` not subscribed, not ticked, `Rows == nil`; ticked `bogus` returns `ErrUnknownService`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/modules/tenantmerge/ -run 'TestTaxPIN|TestDryRun' -v`
Expected: FAIL to compile (`TaxPIN`, `New`, `DryRun` undefined).

- [ ] **Step 3: Write `report.go`, `taxpin.go`, `dryrun.go`**

`DryRun` reads with plain queries, in this order: both tenants, open and completed merges, S outlets and T outlet codes, S and T active memberships, account counts (`App`, `OAuthClient` where `tenant_id` equals S's id as a string, `IntegrationConfig`, `TenantDomain`), T's subscription, S's subscription. It never writes. Blocker messages are plain sentences an owner reads, for example "The Nook has no tax PIN on file. Set it in the business settings before merging."

- [ ] **Step 4: Run the tests and `go vet`**

Run: `go test ./internal/modules/tenantmerge/ -v && go vet ./internal/modules/tenantmerge/`
Expected: PASS (or the DB tests SKIP with "postgres unreachable" when local Postgres is down; then start it and run again before the commit).

- [ ] **Step 5: Commit**

```bash
git add internal/modules/tenantmerge
git commit -m "feat(merge): read-only dry run with blockers, outlet codes and role flags"
```

---

### Task 3: the dry-run endpoint

**Files:**
- Create: `internal/httpapi/handlers/tenant_merge.go`
- Modify: `internal/httpapi/handlers/admin_handler.go` (field `tenantMerges *tenantmerge.Service`, setter `SetTenantMerges`), `internal/httpapi/router.go`, `internal/app/app.go`
- Test: `internal/httpapi/handlers/tenant_merge_test.go`

**Interfaces:**
- Consumes: Task 2 `tenantmerge.New`, `DryRun`, `ErrTenantNotFound`, `ErrUnknownService`, `RoleRanker`.
- Produces:
  - `GET /api/v1/admin/tenants/{tenant_id}/merge/preview?into=<tenant id or slug>&services=treasury,marketflow`, inside the existing `r.Route("/tenants/{tenant_id}", ...)` block, registered only when `deps.AuthHandlers.PreviewTenantMerge != nil`.
  - `func (h *AdminHandler) PreviewTenantMerge(w http.ResponseWriter, r *http.Request)`: 403 `forbidden` unless `requirePlatformOwner(r)`; 400 `invalid_request` for a bad `tenant_id` or an empty `into`; 404 `not_found` for `ErrTenantNotFound`; 400 for `ErrUnknownService`; 200 with the `Report`. Records audit action `auth.tenant_merge.previewed` with target type `tenant`, target id S, and metadata `{target_tenant_id, blocker_codes, can_merge}`.
  - `type mergeRoleRanker struct{ h *AdminHandler }` implementing `RoleRanker` with `businessAdminRank` and `h.platformStaffSet`.

- [ ] **Step 1: Write the failing tests**

- `TestPreviewTenantMergeNeedsPlatformOwner`: claims with `IsPlatformOwner: false` and roles `superuser` get 403.
- `TestPreviewTenantMergeReturnsReport`: Postgres (`newResellerTestClient(t)`), S and T seeded, platform-owner claims, `into` given as T's slug; 200, body `can_merge` false with blocker `tax_pin_missing`, and one audit row `auth.tenant_merge.previewed` whose metadata holds no `tax_pin` key.
- `TestPreviewTenantMergeBadInput`: empty `into` gives 400; unknown `into` slug gives 404; `services=bogus` gives 400.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/httpapi/handlers/ -run TestPreviewTenantMerge -v`
Expected: FAIL to compile (`PreviewTenantMerge` undefined).

- [ ] **Step 3: Write the handler, route and wiring**

`into` is parsed as a UUID first, else looked up by slug. In `app.go`, build `tenantmerge.New(entClient, subscriptionClient, ranker)` next to the tenant backups and call `adminHandler.SetTenantMerges`. When the subscription client is nil the service gets a nil lookup and the dry run reports `plan_unverified`.

- [ ] **Step 4: Run the tests, then build (build slot: claim with both peers first)**

Run: `go test ./internal/httpapi/handlers/ -run TestPreviewTenantMerge -v && go build ./...`
Expected: PASS and a clean build.

- [ ] **Step 5: Commit**

```bash
git add internal/httpapi internal/app
git commit -m "feat(merge): platform-owner dry run endpoint"
```

---

### Task 4: outlet brand and sender

**Files:**
- Create: `internal/services/outletbrand/brand.go`
- Modify: `internal/httpapi/handlers/outlet_handler.go`
- Test: `internal/services/outletbrand/brand_test.go`, `internal/httpapi/handlers/outlet_brand_test.go`

**Interfaces:**
- Produces in `outletbrand`:
  - `const SenderInherit = "inherit"`, `SenderOwn = "own"`
  - `type Brand struct { Name, LogoURL string; Colors map[string]string; Website, ContactEmail, ContactPhone, Sender string }` with JSON tags `name`, `logo_url`, `colors`, `website`, `contact_email`, `contact_phone`, `sender` (all `omitempty` except `sender`)
  - `func Validate(raw any) (map[string]any, error)`: nil in gives nil out. Otherwise it must be an object with only the seven keys. `sender` must be empty, `inherit` or `own`. Each colour must match `^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`, and `colors` may hold only primary, secondary and accent. `website` must be `https://` or `http://`. `contact_email` must parse with `net/mail`. `logo_url` goes through `imageutil.ValidateAndCompressLogoURL` and its result replaces the input. Strings are trimmed, `name` is at most 120 characters, and empty strings are dropped.
  - `func KeepStored(next, existing map[string]any) map[string]any`: when `next` is non-nil and has no `brand` key, it copies `existing["brand"]` over. When `next["brand"]` is nil, it deletes the key.
  - `func Effective(t *ent.Tenant, outletMeta map[string]any) Brand`: each field comes from the outlet when it is set, otherwise from the tenant (name from `t.Name`, `logo_url`, `brand_colors`, `website`, `contact_email`, `contact_phone`). The tenant's `contact_phone` column falls back to `metadata.contact_phone`, which is The Nook's case. `Sender` is `own` only when the outlet says so, otherwise `inherit`. Colours are merged key by key, so an outlet that only sets `primary` keeps the tenant's secondary and accent.
- Outlet handler changes:
  - CreateOutlet and UpdateOutlet validate `req.Metadata["brand"]` with `Validate` before saving, and reply 400 with the error text when it fails. UpdateOutlet runs `KeepStored` on the metadata before `applyOutletPin`.
  - `outletResponse` gains `EffectiveBrand outletbrand.Brand` (JSON `effective_brand`). `outletToResponse` takes the tenant: `outletToResponse(t *ent.Tenant, o *ent.Outlet)`, and every caller passes the tenant it already loaded.
  - The `created`, `updated` and republished outlet events carry `"brand": outletbrand.Effective(t, o.Metadata)`, added through `withOutletContacts`, which also takes the tenant.

- [ ] **Step 1: Write the failing tests**

`brand_test.go`:
- `TestValidate`: accepts `{"name":"The Nook","sender":"own","colors":{"primary":"#0f766e"}}`. Refuses `sender:"parent"`, `colors.primary:"teal"`, `colors.tint`, an unknown key `font`, `contact_email:"nope"` and `website:"ftp://x"`. nil returns nil, nil.
- `TestKeepStored`: if the existing brand is `{name:"The Nook"}` and `next` is `{contact_phones:[...]}`, the brand is kept. A `next` of `{brand:nil}` removes it. A new `next.brand` replaces the old one.
- `TestEffectiveInheritsPerField`: the tenant has name "Urban Loft", primary `#6b2a1b`, secondary `#f36a0c` and a logo. The outlet sets name "The Nook" and primary `#0f766e`. The result is name "The Nook", primary `#0f766e`, secondary `#f36a0c`, the tenant's logo and sender `inherit`. With outlet `sender:"own"` the result's sender is `own`. A tenant with only `metadata.contact_phone` gives that phone.

`outlet_brand_test.go` (Postgres, `newResellerTestClient`):
- `TestUpdateOutletKeepsBrandOnMetadataReplace`: store a brand, then PUT metadata `{contact_phones:[...]}`. The stored brand is still there, and the outbox `auth.outlet.updated` payload has `brand.name == "The Nook"`.
- `TestCreateOutletRejectsBadBrand`: `metadata.brand.sender = "parent"` gets 400.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/services/outletbrand/ ./internal/httpapi/handlers/ -run 'TestValidate|TestKeepStored|TestEffective|Brand' -v`
Expected: FAIL to compile.

- [ ] **Step 3: Write `brand.go` and change the outlet handler**

- [ ] **Step 4: Run the tests and the whole handlers package**

Run: `go test ./internal/services/outletbrand/ ./internal/httpapi/handlers/ && go vet ./internal/services/outletbrand/ ./internal/httpapi/handlers/`
Expected: PASS. The existing outlet tests still pass after the `outletToResponse` and `withOutletContacts` signature change.

- [ ] **Step 5: Commit**

```bash
git add internal/services/outletbrand internal/httpapi/handlers
git commit -m "feat(outlets): outlet brand and sender in metadata.brand, inherited per field"
```

---

### Task 5: outlet on tenant domains and in the public lookups

**Files:**
- Modify: `internal/ent/schema/tenantdomain.go`, `internal/services/domains/service.go`, `internal/httpapi/handlers/domain_handler.go`, `internal/httpapi/handlers/admin_handler.go` (`PublicTenantResponse` at line 666 and the two public lookups)
- Test: `internal/services/domains/outlet_test.go` (uses `openDomainsDB` with its own schema name), `internal/httpapi/handlers/public_tenant_test.go`

**Interfaces:**
- Consumes: Task 4 `outletbrand.Effective`.
- Produces:
  - ent field `outlet_id` (UUID, `Optional().Nillable()`, comment "Outlet the domain serves; empty means the whole tenant") and an index on `outlet_id`.
  - `domains.Service.Create(ctx, tenantID uuid.UUID, outletID *uuid.UUID, rawHost, service, createdBy string) (Domain, error)`. A non-nil `outletID` must be an outlet of `tenantID`, otherwise it returns `ErrOutletNotFound`. Every existing caller passes nil.
  - `var ErrOutletNotFound = errors.New("outlet not found for this tenant")`, which `DomainHandler.fail` maps to 404 `not_found`.
  - `func (s *Service) checkOutlet(ctx context.Context, tenantID uuid.UUID, outletID *uuid.UUID) error`
  - `Domain` gains `OutletID *uuid.UUID` (JSON `outlet_id,omitempty`).
  - `Resolution` gains `OutletID *uuid.UUID` (`outlet_id,omitempty`), `OutletCode string` (`outlet_code,omitempty`) and `Brand outletbrand.Brand` (`brand`, the outlet's effective brand, or the tenant's brand when the domain has no outlet).
  - `CreateDomain` body gains `outlet_id` (string, optional; a bad UUID gives 400).
  - `PublicTenantResponse` gains `Outlet *PublicOutletBrand` (JSON `outlet,omitempty`), where `PublicOutletBrand{ID, Code, Name string; Brand outletbrand.Brand}`. `GetTenantBySlugPublic` and `GetTenantByIDPublic` fill it when `?outlet=<code>` names an active outlet of the tenant. An unknown code leaves it out and still returns 200.

- [ ] **Step 1: Write the failing tests**

- `TestCheckOutletRefusesOtherTenantsOutlet`: `checkOutlet(ctx, tenantA, &outletOfB)` returns `ErrOutletNotFound`, `checkOutlet(ctx, tenantA, &outletOfA)` and `checkOutlet(ctx, tenantA, nil)` return nil. `Create` calls `checkOutlet` right after the hostname is normalised. The helper is tested directly because `Create` needs a live cluster (`Enabled()`).
- `TestResolveCarriesOutletBrand`: insert an active domain row with `outlet_id`. `Resolve` returns `OutletCode == "THE-NOOK"`, `Brand.Name == "The Nook"` and `Brand.Sender == "own"`. A domain row without an outlet gives the tenant's name and `OutletID == nil`.
- `TestPublicTenantOutletBrand` (in `public_tenant_test.go`): `/by-slug/urban-loft?outlet=THE-NOOK` has `outlet.brand.name == "The Nook"`. Without `?outlet` the `outlet` key is absent. `?outlet=NOPE` returns 200 without `outlet`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/services/domains/ ./internal/httpapi/handlers/ -run 'Outlet' -v`
Expected: FAIL to compile.

- [ ] **Step 3: Change the schema, run `go generate ./internal/ent`, then update the service, handlers and callers**

`Resolve` loads the outlet when `outlet_id` is set, through the same cached path it already uses. A brand change can take up to the existing 60 s `resolveTTL` to show, which is acceptable and documented in the comment.

- [ ] **Step 4: Run the tests, then build (build slot)**

Run: `go test ./internal/services/domains/ ./internal/httpapi/handlers/ && go vet ./... && go build ./...`
Expected: PASS and a clean build.

- [ ] **Step 5: Commit**

```bash
git add internal/ent internal/services/domains internal/httpapi
git commit -m "feat(domains): a domain can serve one outlet and resolves with its brand"
```

---

### Task 6: docs, full test run, push

**Files:**
- Modify: `docs/integrations.md` (the `auth.outlet.created` and `auth.outlet.updated` rows say the payload carries `brand`; a new "Tenant merge" section names the preview endpoint and the blocker codes), `docs/architecture.md` (`tenant_merges` and outlet brand in the data model), `docs/superpowers/specs/2026-12-19-tenant-merge-design.md` (one status line: step 1 built, with the commit), `d:/Projects/Codevertex/.claude/plans/owner-away-decisions-2026-12-22.md` Part B (the calls made here: `THE-NOOK` code rule, `plan_unverified` blocks, PIN fallback to metadata, every S outlet `own`).

- [ ] **Step 1: Write the docs.**
- [ ] **Step 2: Full run (build slot).** Run `go test ./... 2>&1 | tail -30`. Expected: `ok` for every package, or SKIP for the DB tests when Postgres is down.
- [ ] **Step 3: Scan staged changes for secrets.** Look for `ghp_`, `github_pat_`, `sk_`, `Bearer `, `password=` and real PINs. Expected: nothing found.
- [ ] **Step 4: Rebase on `origin/main`, push to main, and watch CI until it finishes, up to 20 minutes, polling by `headSha`.**
- [ ] **Step 5: Production read-only check after deploy.** `GET /api/v1/admin/tenants/<the-nook id>/merge/preview?into=urban-loft` with the platform token. Expected: `can_merge` false, blockers `[tax_pin_missing]`, Taka flagged `role_lower`, outlet code `THE-NOOK`. Record the result in Part B.
