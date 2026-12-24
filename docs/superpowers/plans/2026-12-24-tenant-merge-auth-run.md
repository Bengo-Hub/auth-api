# Tenant merge, step 1b (auth-api): the merge run Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a platform owner confirm a clean dry run. Auth then moves the account (outlets, people, apps, keys and domains) in one transaction, marks S merged, asks each service to move its part, and records each service's answer.

**Architecture:** A `tenantmerge.Service.Start` method re-runs the dry run, refuses on any blocker or a wrong typed slug, and writes the `tenant_merges` row. It does the account move in one ent transaction, together with the outbox events: outlet updates, the tenant update and `auth.tenant.merge.requested`. A NATS subscriber records `<service>.tenant.merge.completed|failed` into the row's steps. A retry publishes the request again for one service, and a step with no answer before the timeout is shown as failed rather than left hanging.

**Tech Stack:** Go, Ent, the shared outbox (`internal/platform/outbox.Write`, which accepts a tx client), `eventslib.QueueSubscribe` (shared-events), chi.

**Spec:** `docs/superpowers/specs/2026-12-19-tenant-merge-design.md`. It builds on `docs/superpowers/plans/2026-12-23-tenant-merge-auth.md` (the dry run, `mergestate`, `outletbrand`).

## Global Constraints

- Platform owners only (`requirePlatformOwner`). The body must carry `confirm_slug` equal to S's slug.
- Nothing moves unless the dry run at that moment has no blockers.
- The account move is one transaction. It either moves everything or nothing.
- Fix forward with no undo: a failed service leaves its rows on S until a retry succeeds (owner, 2026-12-19).
- S is never deleted. Its status becomes `merged`, and its metadata gains `merged_into` (T's id), `merged_into_slug`, `merged_at` and `merge_id`.
- A person in both tenants keeps T's roles and is never given a second membership.
- Retries are started only by the owner. No automatic redelivery loop. A step with no answer after `MERGE_STEP_TIMEOUT` (config, default `30m`) shows as failed with the reason "no answer from <service>".
- The tax PIN never appears in an event, a log or an audit row.

## Review Focus

1. Two owners confirming the same merge at once must start one merge, not two. The open-merge check and the insert happen in the same transaction, which locks S's tenant row. Test in Task 2.
2. An outlet of S that already has `metadata` (contact phones, the map pin, `etims_branch_id`) keeps every key when the brand is added. Test in Task 2.
3. A member of T whose manager role is limited to some outlets gains the moved outlets. A T admin, or a manager with no limit, is left unchanged, because adding a list would narrow them. Test in Task 2.
4. A user whose `primary_tenant_id` is S signs in to T afterwards rather than landing on a business that refuses them. Test in Task 2.
5. A result event for an unknown merge or service, or arriving twice, changes nothing and does not panic. Test in Task 3.

---

### Task 1: dry run additions for the run

**Files:** Modify `internal/modules/tenantmerge/report.go`, `dryrun.go`, and `dryrun_test.go`.

**Interfaces:**
- `PersonMove.GainsTargetAdmin bool` (JSON `gains_target_admin`): a person joining T whose S roles include an admin role becomes an admin of all of T. The flag is shown for the owner to see, and is not a blocker. (Replaced on 2026-12-24 by `admin_limited`; see the last note under Task 2.)
- `Report.Steps []string` (JSON `steps`) lists the services that will be asked to move their part. These are subscriptions, then every `HistoryServices` entry S subscribes to. `ServiceScope.Ticked` only says whether that service also moves history.
- Admin detection reuses `hasTenantAdminRole(roles)` through a new `RoleRanker` method, `IsAdmin(roles []string) bool`. Task 2 also needs `MultiOutlet(roles []string) bool`, which is `holdsMultiOutletRole`. Both are added now.

- [x] Test `TestDryRunFlagsJoiningAdmin`: a new S member with roles `admin` gets `gains_target_admin`, and a cashier does not. Test `TestDryRunSteps`: S subscribes to treasury, marketflow and notifications, so `Steps` is `["subscriptions","treasury","marketflow","notifications"]`, in `HistoryServices` order after subscriptions.
- [x] Implement, run `go test ./internal/modules/tenantmerge/`, and commit `feat(merge): flag joining admins and list the services asked to move`.

### Task 2: `Start`, the account move

**Files:** Create `internal/modules/tenantmerge/start.go` and `start_test.go`.

**Interfaces:**
- `type StartInput struct { SourceID, TargetID uuid.UUID; Services []string; ConfirmSlug, RequestedBy string }`
- `func (s *Service) Start(ctx context.Context, in StartInput) (*ent.TenantMerge, *Report, error)`
- Errors: `ErrBlocked` (wraps the report; the handler returns 409 with the report), `ErrConfirmMismatch` (400), and `ErrTenantNotFound` and `ErrUnknownService` as in the dry run.
- Events written in the transaction, through `outbox.Write(ctx, tx.Client(), ...)`:
  - `auth.outlet` `updated` for each moved outlet, with the same payload the outlet handler sends. `tenantmerge` cannot import `handlers`, so the payload builder moves to a new `internal/platform/outletevent` package. It is `outletevent.Data(t *ent.Tenant, o *ent.Outlet) map[string]any`, which covers today's base fields plus `withOutletContacts`. The outlet handler calls it too, so there is one builder.
  - `auth.tenant` `updated` for S, with `status: merged` and `merged_into`.
  - `auth.tenant.merge` `requested`, aggregate id = merge id, tenant id = T. Payload: `merge_id`, `source_tenant_id`, `source_slug`, `target_tenant_id`, `target_slug`, `outlets` (`[{id, code, name}]`), `outlet_map` (`{S outlet id: same id}`), `steps` (`[{service, history bool}]`).

Rules the tests pin:
- **Outlets keep their ids.** Each S outlet's row is moved: `tenant_id` becomes T, `code` and `name` come from the report, `is_hq` becomes false, and `metadata` keeps all its keys and gains `brand` (`Brand.Map()`). The ids every service already stores stay valid, so `outlet_map` is the identity.
- **People.**
  - A user with no T membership joins with S's roles. A single-outlet role gets `outlet_id` set to their S home outlet, or S's HQ when they have none. A multi-outlet role gets `outlet_ids` = all moved outlets. An admin role gets neither.
  - An existing T member whose T roles are a multi-outlet role with a non-empty `outlet_ids` gains the moved outlets. Any other existing T member is left as is.
  - Every active S membership becomes status `merged`.
  - Users with `primary_tenant_id` = S get T.
- **Account.** `App.tenant_id`, `IntegrationConfig.tenant_id`, `OAuthClient.tenant_id` (a string) and `TenantDomain.tenant_id` move to T. A domain with no outlet gets `outlet_id` = S's HQ outlet, so The Nook's domain stays The Nook's.
- **S.** Status `merged`, plus the four metadata keys. T is unchanged.
- **Merge row.** The status goes `requested`, then `moving_account`, then `waiting_services`, or `completed` when `Steps` is empty. It holds `report`, `services`, `outlet_map` and `steps` (`account` done, each service `pending`). Audit `auth.tenant_merge.started`.
- **Concurrency.** The transaction starts with `SELECT ... FOR UPDATE` on S's tenant row (`tx.Tenant.Query().Where(tenant.ID(S)).ForUpdate().Only`), then re-checks for an open merge.

Built 2026-12-24, with these changes from the text above:
- The lock is an `UPDATE` of `updated_at` on both tenant rows, in id order, not `ForUpdate()`. This repo's ent is generated without `sql/lock`, and turning it on rewrites every query builder for one lock. Postgres holds the update's row lock to the end of the transaction, the same as `FOR UPDATE`, and the id order keeps a merge of A into B and one of B into A from deadlocking. Under the lock the start reads the tenants again and re-runs the tenant checks, the outlet plan, the people plan and the room check.
- The `auth.tenant` `updated` event for S is not written by `Start`. The handler sends it after the commit through `publishTenantLifecycleEvent` (Task 4), which already builds the full payload treasury reads, with `merged_into` added. So the rule is that the merge's own events never carry the tax PIN; the tenant event carries it as it always has.
- An integration is unique per tenant and name, so one T already has stays with S. The dry run lists those names in `account.integrations_kept`.
- A moved outlet's brand is `outletbrand.Effective(S, outlet metadata)`, so an outlet that had its own brand fields in S keeps them. `OutletMove` gains `source_hq`, and with no HQ flagged the oldest outlet takes S's domains.
- A joiner with a multi-outlet role keeps the outlet ids they had in S (the ids did not change); only one tenant-wide in S is limited to all the moved outlets.
- `TestStartPrimaryTenant` is part of `TestStartMovesTheAccount`. Added `TestStartKeepsTargetIntegration` and `TestStartNoHQDomainOutlet`.
- Changed 2026-12-24 after the owner's answer on The Nook's shared login: an `admin` or `superuser` of S no longer joins T tenant-wide. `RoleRanker.JoinRoles` (handlers `mergeJoinRoles`) swaps those roles for one `manager`, limited to all the moved outlets with S's HQ as home. `PersonMove.GainsTargetAdmin` became `AdminLimited` (JSON `admin_limited`), and every joiner now shows `target_roles`. Tests: `TestDryRunLimitsJoiningAdmin`, the `desk` member in `TestStartMemberOutlets`, and `TestMergeJoinRoles`.

- [x] Write the tests:
  - `TestStartMovesTheAccount`, on the Nook fixture with both PINs set. It covers every rule above, the three event kinds in the outbox, and S's outlet keeping its `contact_phones`.
  - `TestStartRefusesBlockedOrMistyped`: a missing PIN gives `ErrBlocked` and nothing changed. `confirm_slug: "urban-loft"` gives `ErrConfirmMismatch`.
  - `TestStartTwiceStartsOnce`: two goroutines start, one wins, and the other gets `ErrBlocked` with `merge_open`.
  - `TestStartMemberOutlets`: a limited manager in T gains the outlet, while an unlimited manager and an admin do not change.
  - `TestStartPrimaryTenant`.
- [x] Implement `start.go` and `internal/platform/outletevent`, and switch the outlet handler to `outletevent.Data`.
- [x] Run `go test ./internal/modules/tenantmerge/ ./internal/httpapi/handlers/ -run 'Start|Outlet'` (build slot), then commit `feat(merge): the account move in one transaction`.

### Task 3: results from the services, the timeout, retry

**Files:** Create `internal/platform/events/merge_result_subscriber.go` and its test, and `internal/modules/tenantmerge/steps.go` and its test.

**Interfaces:**
- `func (s *Service) RecordResult(ctx context.Context, mergeID uuid.UUID, service string, ok bool, rows int, reason string) error`. It loads the row `FOR UPDATE`. It ignores an unknown merge, a service not in `steps`, or a step already `done`. It sets the step to `done` or `failed`, with attempts, last_error and updated_at. Then it sets the merge status to `mergestate.Overall(steps)` (only through `CanMove`), and sets `completed_at` once the merge completes.
- `func (s *Service) Status(ctx context.Context, sourceID uuid.UUID) (*ent.TenantMerge, error)` returns the newest merge of S. Before it returns, any step `pending` or `running` for longer than `timeout` becomes `failed` with "no answer from <service>", saved back.
- `func (s *Service) Retry(ctx context.Context, mergeID uuid.UUID, service string) error` only works on a `failed` step of a `needs_attention` merge. It sets the step to `pending`, adds one attempt, moves the status to `waiting_services`, and writes `auth.tenant.merge.requested` with `steps` holding only that service.
- `MergeResultSubscriber` uses `QueueSubscribe` on `*.tenant.merge.completed` and `*.tenant.merge.failed`, with queue `auth-tenant-merge`. The payload is `{merge_id, service, rows, reason}`. A malformed payload is logged and dropped.
- Config: `Merge.StepTimeout` from `MERGE_STEP_TIMEOUT`, default `30m`, in `internal/config`.

Built 2026-12-24, with these changes from the text above:
- The merge row lock is the same `UPDATE` as the tenant lock in Task 2. `Status` only takes it when a step has expired, so a plain read changes nothing.
- A step's `attempts` counts the requests sent: `Start` sets 1 for each service step, since its requested event is the first; `Retry` adds one. `StepState` gains `rows`.
- A success that arrives after its step timed out still counts, and moves a merge needing attention on to completed (through `waiting_services`, as `CanMove` allows). The merge's `last_error` is the first failed step by name with its reason, cleared once nothing has failed.
- The service is the payload's `service`, or the subject's first token. Added `TestSubscriberHandles`.

- [x] Write the tests:
  - `TestRecordResultCompletes`: two steps both done give `completed`.
  - `TestRecordResultFailedThenRetry`: a failure gives `needs_attention`. A retry gives `waiting_services` and one new event. A late duplicate `completed` for a step already done changes nothing.
  - `TestStatusTimesOut`: a step 31 minutes old becomes failed.
  - `TestRecordResultIgnoresUnknown`.
  - `TestSubscriberParses`.
- [x] Implement, wire the subscriber in `app.go` next to `EtimsBranchSubscriber`, run the tests, and commit `feat(merge): service results, step timeout and retry`.

### Task 4: endpoints and the merged-tenant lookup

**Files:** Modify `internal/httpapi/handlers/tenant_merge.go`, `router.go`, `admin_handler.go` and the tests.

**Interfaces:**
- `POST /api/v1/admin/tenants/{tenant_id}/merge`. The body is `{into, services, confirm_slug}`. It returns 201 with `{merge, report}`, 409 `merge_blocked` with the report, or 400 for a mismatch.
- `GET /api/v1/admin/tenants/{tenant_id}/merge` returns the newest merge (404 when none).
- `POST /api/v1/admin/tenants/{tenant_id}/merge/{merge_id}/retry?service=treasury` returns 202, 409 when the step is not failed, or 404.
- The public by-slug and by-id lookups of a merged S add `merged_into` `{id, slug, outlet_code}`, where `outlet_code` is S's HQ outlet in T. This lets an app built for S switch to `CODEVERTEX_TENANT=<slug>` and `CODEVERTEX_OUTLET=<code>`.
- Each call is audited (`auth.tenant_merge.started`, `auth.tenant_merge.retried`). Only a platform owner can call them, and all are under the existing `/tenants/{tenant_id}` block.

Built 2026-12-24, with these changes from the text above:
- After the commit the start handler sends `auth.tenant.updated` for S through `publishTenantLifecycleEvent`, which now adds `merged_into` for a merged tenant, and drops both slugs from the tenant cache.
- `outlet_code` comes from a fifth metadata key on S, `merged_into_outlet_id` (S's HQ outlet). The lookup reads the outlet and the parent by id, so it shows their current code and slug even after a rename in T.
- A 409 for a blocked start carries the report in `details.report`; a mistyped slug is 400 `confirm_mismatch`; retrying a step that has not failed is 409 `step_not_failed`; a merge id of another business is 404.
- The tests are in `tenant_merge_run_test.go`. The full `go build ./...` runs with Task 5.

- [x] Write the handler tests (403 for a non-owner, 409 blocked, a happy path with 201, status, retry, and the `merged_into` lookup). Implement, run the handler tests and `go build ./...` (build slot), and commit `feat(merge): start, status and retry endpoints; merged business lookups point to the parent`.

### Task 5: docs, full run, push

- [x] Update `docs/integrations.md` "Tenant merge" with the event contract: `auth.tenant.merge.requested` and the result subjects the services publish, with their payloads. Update the spec status line and Part B of the decisions file.
- [x] Run `go test ./...` (build slot), scan for secrets, push to main, and watch CI by `headSha`. Pushed 2d0ba9c on 2026-12-24; both workflows passed and it is deployed.
- [x] Do not run the merge in production. That waits for the owner's own confirmation.

Follow-up the same day: the request payload gained `hq_outlet_id` (the outlet S as a whole became), which the subscriptions step needs for S's email domains, and the docs now say the answer subject starts with the service's own subject prefix (`subscription.` for subscriptions-api).
