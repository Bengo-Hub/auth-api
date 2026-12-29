# auth-api -- Architecture

**Service**: auth-api (Go)
**Deployed**: authapi.codevertexafrica.com
**Port**: 4101
**Source of truth for**: tenants, outlets (all downstream services mirror via JIT sync + NATS events)

---

## Stack

| Layer | Technology |
|-------|-----------|
| Language | Go 1.22+ |
| HTTP | Chi router, shared-auth-client middleware |
| ORM | Ent (auto-generated, `internal/ent`) |
| Database | PostgreSQL 16 |
| Cache | Redis 7 (rate limit, revocation, integration credentials; GET `/api/v1/auth/me` cached by user ID, TTL = token expiry) |
| Events | NATS JetStream (stream: `auth`, subjects: `auth.*`); env: `EVENTS_NATS_URL` or `AUTH_EVENTS_NATS_URL` |
| Observability | Zap logger, Prometheus `/metrics` |
| Auth | Self-issued JWT (RS256, JWKS endpoint) |
| Migrations | Ent auto-migrate (transitioning to Atlas versioned migrations) |
| Shared libs | shared-auth-client, shared-events |

### Atlas migration transition

Auth-api currently uses Ent's `client.Schema.Create()` for auto-migration. All future schema changes must use Atlas:

1. Scaffold Ent schemas in `internal/ent/schema/`
2. Generate Atlas migrations: `atlas migrate diff --env ent`
3. Store in `migrations/` (versioned, sequential)
4. Apply via CI: `atlas migrate apply --url $DATABASE_URL`
5. No `client.Schema.Create()` in production paths

---

## Directory layout

```
auth-api/
  cmd/api/main.go              -- entry point, signal handling
  config/example.env           -- environment template
  internal/
    app/app.go                 -- bootstrap, DI, server wiring
    config/config.go           -- envconfig (AUTH_ prefix)
    database/postgres.go       -- database connection, Ent client init
    httpapi/
      handlers/
        admin_handler.go       -- tenant, client, entitlement, key rotation admin APIs
        oidc_handler.go        -- OIDC/OAuth2 endpoints (authorize, token, userinfo, jwks)
    services/
      auth/service.go          -- login, signup, refresh, logout, MFA, password reset
      oidc/service.go          -- OIDC provider logic, code exchange, consent
    ent/                       -- Ent-generated ORM (schema, client, predicates)
      schema/                  -- Ent schema definitions (users, tenants, sessions, etc.)
  docs/
    erd.md                     -- entity relationship overview
    integrations.md            -- cross-service integration guide
    developer-api.md           -- API consumer reference
    PRODUCTION-SETUP.md        -- production deployment guide
    local-testing.md           -- local dev instructions
    https-setup.md             -- TLS/certificate setup
```

---

## Core Responsibilities

### OAuth2/OIDC Provider

Auth-api is the **central identity provider** for all Codevertex services. It implements:

- **Authorization Code + PKCE** flow for web/SPA clients
- **Client Credentials** grant for service-to-service auth (roadmap)
- **Device Authorization** grant for kiosk/TV devices
- **JWKS endpoint** (`/.well-known/jwks.json`) for offline token validation
- **OpenID Connect Discovery** (`/.well-known/openid-configuration`)
- **UserInfo endpoint** for standard OIDC claims

### Tenant Management

- CRUD for tenants (organisations subscribed to Codevertex)
- Tenant slug as canonical identifier across all microservices
- Tenant domains and cookie configuration for SSO
- Tenant policies (password, session, MFA enforcement)
- Feature entitlements synced from treasury-api

### Tenant hard delete (2026-11-03)

Deleting a tenant (`DELETE /admin/tenants/{id}`) and declining a registration
(`POST /admin/tenants/{id}/reject`, after the founder is emailed) both run `purgeTenant`
(`internal/httpapi/handlers/tenant_purge.go`), user rule: a declined tenant leaves nothing behind.

1. Accounts whose only membership is this tenant are deleted (`deleteUserTx`, shared with
   `AdminPurgeUser`); accounts in other tenants keep those memberships.
2. Reseller and referral links to the tenant are cleared.
3. Every auth row with the tenant's `tenant_id`, then the tenant row, by shared-events
   `TenantPurger` (schema-driven, FK order by retry, outbox tables skipped).
4. `tenant.purge` (reason `tenant_deleted` or `registration_rejected`, `confirmed: true`) goes on
   the outbox, and `auth.user.deleted` for each removed account.

The platform tenant is refused. Every service with tenant data consumes `tenant.purge`: pos,
inventory, treasury, logistics, ordering and marketflow (own table plans, reason check now
shared-events `IsTenantPurgeReason`), and subscriptions, notifications, ticketing, hospital,
library, projects, maskani and erp through the shared `TenantPurger`. subscriptions-api still sends
`tenant.purge` with reason `dormancy` for a dormant account a platform owner confirms.

### Outlet Management (source of truth)

Auth-api owns the canonical outlet/branch registry. All downstream services mirror outlet data — they never manage outlets independently.

- CRUD for outlets (`GET/POST/PUT /api/v1/tenants/{slug}/outlets`)
- Outlet fields: `id` (deterministic UUID), `code`, `name`, `use_case`, `is_hq`, `status`, `address`, `pin_login_message`
- Deterministic outlet UUID formula (shared across ALL services):
  ```go
  uuid.NewSHA1(uuid.NameSpaceURL, []byte(fmt.Sprintf("bengobox:cafe:outlet:%s:%s", tenantSlug, outletSlug)))
  ```
- On SSO login: if tenant has multiple outlets, the token response includes `requiresOutletSelection: true` + outlet list; client calls `POST /api/v1/auth/select-outlet` to exchange for a final JWT with outlet claims
- JWT outlet claims (`shared-auth-client v0.6.0`): `outlet_id`, `outlet_code`, `outlet_use_case`, `is_hq_user`
- Outlet brand and sender (2026-12-23): `metadata.brand` holds what an outlet sets for itself, and
  `internal/services/outletbrand` fills the rest from the tenant when it is read, never by copying.
  `sender: own` marks a sub-business that sends only from its own number and address. A tenant
  domain may serve one outlet (`tenant_domains.outlet_id`). See integrations.md, "Outlet brand and
  sender".

### Tenant merge (2026-12-23)

`tenant_merges` records each merge of one business into another as one more of its outlets: the
two tenants, the ticked services, the outlet map, the confirmed dry run and one state per step
(`internal/modules/tenantmerge/mergestate`). A merge is fixed forward and never deleted. The dry
run (`internal/modules/tenantmerge`) reads only auth's tables and the target's plan. The start
(`start.go`) does auth's own move in one transaction, with the outlet and merge events in the same
outbox write, and each service then runs its step on `auth.tenant.merge.requested` and answers on
`<service>.tenant.merge.completed|failed` (`steps.go`, `platform/events/merge_result_subscriber.go`).
The outlet event payload has one builder, `internal/platform/outletevent`. See integrations.md,
"Tenant merge".

### User & Role Management

- User registration, login, password reset
- MFA (TOTP with backup codes)
- Social login (Google, GitHub, Microsoft, TikTok)
- User-tenant memberships with global roles
- Permission-based RBAC enforcement
- Which services keep each member (see Member services below)
- HR decides whether a person still works for a company: an exit recorded in erp-api closes their
  login there, and taking them back opens it again (`internal/services/members/employment.go`,
  2026-12-30; the rules are in integrations.md under "Webhook Pattern")

### Member outlets

Decided by the user on 2026-11-05. `tenant_memberships.outlet_id` is the home outlet and
`outlet_ids` is the list a manager is limited to.

- Manager, Accountant and Warehouse Manager may hold several outlets or the whole tenant. An empty
  list means tenant-wide, so nobody changes until an admin sets a list.
- Every other staff role, Floor Supervisor included, holds one outlet. A member with several roles
  gets the widest, and an admin is always tenant-wide.
- New staff added by a person with no outlet chosen get the default outlet: HQ, else the oldest active
  outlet.
- The list travels in the `outlet_ids` token claim, set wherever tokens are enriched, and in the
  `auth.user.updated` event. POS, Inventory and Books hold the caller to it through the shared
  auth-client helpers (`OutletRestricted`, `AllowsOutlet`, `RestrictedHomeOutlet`). An outlet off the
  list is ignored and the session opens one they hold. A change reaches a person at their next sign-in.
- POS and Inventory PIN logins mint their own tokens, so they read
  `GET /api/v1/s2s/tenants/{tenant_id}/members/{user_id}/outlet-limit`. If auth cannot be reached the
  login carries on with no limit, so an outage never locks staff out of the till.
- The tenant outlet list filters to the caller's list when called with their token, and pos-ui and
  treasury-ui hide All Outlets for a token with a limit.
- A limited manager works one outlet at a time. There is no combined view across only their outlets.

### Member services

auth-api decides which services keep a local copy of each tenant member (their user, roles,
outlets and PIN in that service), in `internal/services/access`. Decided by the user on 2026-11-03:

- A platform admin gets every service (`*`).
- A tenant admin (`superuser`, `admin`) gets every service the tenant's plan entitles it to; in a
  tenant no plan gates (platform owner, demo, subscription exempt, pay-per-transaction) that is
  every service. Other members of such a tenant still follow the rules below, so a demo tenant's
  ERP persona is not copied into POS.
- Any other member gets the services assigned to them (`tenant_memberships.services`), within the
  plan. A tenant admin assigns them on the Team tab (Service Access); each service needs one of the
  member's roles (scoped to it, granting its permissions, or a cross-service job role such as
  manager), otherwise the update answers 422 `role_required_for_service` with the roles that would
  qualify. A service adding a member for itself (its own team page through the S2S member
  endpoint, or a terminal PIN) grants itself.
- A member nobody assigned yet follows their roles: role scope plus the services of their auth
  permissions. A cross-service job role, or a role auth does not know, keeps every planned service
  until an admin assigns, so nobody loses access by default.

The answer travels as `services` on every `auth.user` created/updated/pin_set event (one hook in
`outbox.Write`) and as the `user_services` token claim. Any lookup failure leaves it out, never
empty. Services read it through shared-events `UserRelevance` (v0.9.0, `Service` set) and
auth-client `Claims.AllowsUserService` (v0.17.1): a decided "not here" removes their copy; an
absent list keeps their previous behaviour. Wired in inventory, pos, treasury, logistics and
ordering. The S2S users list takes `?service=`.

`auth-member-services` (in the image) prints every active member's services (dry run); with
`-apply` it republishes `auth.user.updated` for them, so each service removes copies it should not
hold by the same rules as live events.

### API Key Management

- Create/list/revoke API keys per tenant
- SHA-256 hashed storage (plain key shown only on creation)
- Scope-based access control
- Validation endpoint for service-to-service auth

### Session & Token Management

- JWT access tokens (RS256, 8-hour default, `ACCESS_TTL`)
- Opaque refresh tokens (rotated on use; each refresh extends the session)
- Session lifetime since last use: 24 hours for staff apps (`REFRESH_TTL`), 7 days for the apps in `LONG_REFRESH_CLIENTS` (rider and customer-facing, `LONG_REFRESH_TTL`)
- One person keeps the 5 most recently used sessions per app (`MAX_SESSIONS_PER_CLIENT`); older ones end with reason `session_limit` when a new one starts, and the cleanup job purges them
- A sign-in on the accounts portal (request Origin equals `AUTH_UI_URL`) is the portal's own SSO session and is recorded with no client, so it does not count towards the app's limit; the app's session comes from the code exchange. `client_id` still decides roles. An app that signs in directly from its own origin (hadia-ui's phone code) keeps its client
- Session tracking with device/IP binding
- Token revocation and introspection
- Key rotation with JWKS history

---

## Multi-Tenancy Model

- Every entity carries `tenant_id` for organisational isolation
- Tenant slug appears in URLs for downstream services (not in auth-api URLs directly)
- JWT claims include `tenant_id`, `tenant_slug`, `roles`, `scopes`
- Downstream services extract tenant context from JWT -- they never duplicate user/tenant tables

### Downstream tenant + outlet sync (JIT)

All Go backends (ordering-backend, notifications-api, subscriptions-api, treasury-api, pos-api, inventory-api, logistics-api) use a **uniform JIT (just-in-time) sync** workflow:

1. **Auth-api** is the source of truth for tenants AND outlets. Endpoints: `GET /api/v1/tenants/by-slug/{slug}` and `GET /api/v1/tenants/{slug}/outlets` (both public, no auth required).
2. When the **authorize** URL includes `?tenant=urban-loft` (or another slug), auth-api stores it in the authorization code metadata. On **token exchange**, the issued tokens carry `tenant_id`, `tenant_slug`, `outlet_id`, `outlet_code`, `outlet_use_case`, and `is_hq_user`.
3. If a tenant has multiple outlets, the token response includes `requiresOutletSelection: true`. The client navigates to `/{orgSlug}/auth/select-outlet`, calls `POST /api/v1/auth/select-outlet` with `ssoExchangeToken + outletId`, and receives a final JWT with outlet claims embedded.
4. Each downstream service's **tenant syncer** GETs the tenant from auth-api and upserts it locally. On first login per outlet, the service also syncs the outlet row via the outlets endpoint.
5. Outlet UUIDs are **deterministic** across all services — computed from the same formula. Services never generate their own outlet IDs.
6. **codevertex** is the platform owner tenant (elevated access). **codevertex-demo** is the cross-platform demo tenant with 6 outlets covering every use case. No separate sync job is required; sync on first request per tenant/outlet is sufficient.

---

## Tenant opening hours

auth-api owns each tenant's trading hours in tenant metadata `opening_hours`, next to the tenant's
`timezone`:

```json
"opening_hours": {
  "monday": {"open": "07:30", "close": "22:30"},
  "saturday": [{"open": "08:00", "close": "14:00"}, {"open": "17:00", "close": "23:00"}]
}
```

A day left out is closed, a close earlier than the open runs past midnight, and no key means the
hours are not set (readers treat that as always open). Tenant admins edit it with the rest of the
profile through `PUT /api/v1/tenants/{tenant_id}`; `tenant_opening_hours.go` validates it (400
`invalid_opening_hours`) and stores clocks zero padded. It is returned by the public
`GET /api/v1/tenants/by-slug/{slug}` inside `metadata` and published on `auth.tenant.created` and
`auth.tenant.updated` as `opening_hours`.

Services never keep their own copy. They read it through the shared tenant cache
(`cache.TenantDetails.TenantOpeningHours().IsOpenAt(now, details.TenantLocation())`, shared cache
v0.5.11), which reads the clock in the tenant's zone. ordering-backend uses it for the store's
open state and delivery slots unless an outlet sets its own `outlets.opening_hours` override, and
the cafe website shows it.

## Event Publishing

Auth-api publishes domain events to NATS JetStream:

| Subject | Trigger | Consumers |
|---------|---------|-----------|
| `auth.tenant.created` | New tenant registered | All downstream services |
| `auth.tenant.updated` | Tenant metadata changed | All downstream services |
| `auth.tenant.synced` | Periodic/manual sync | All downstream services |
| `auth.user.created` | New user registered | Services in the payload's `services` |
| `auth.user.updated` | User profile, roles or services changed | Services in `services`; others remove their copy |
| `auth.role.assigned` | Role assigned to user | All downstream services |
| `auth.outlet.created` | New outlet created | pos-api, ordering-backend, inventory-api |
| `auth.outlet.updated` | Outlet name/use_case/status/brand changed (payload carries the effective `brand`) | pos-api, ordering-backend, inventory-api |
| `auth.outlet.archived` | Outlet deactivated | pos-api, ordering-backend, inventory-api |

Events use the outbox pattern: written to `outbox_events` table in the same transaction as the domain change, then published by a background worker.

---

## Seed Data

| Entity | Value | Notes |
|--------|-------|-------|
| Platform admin | `admin@codevertexafrica.com` | `superuser` role on all tenants |
| Platform tenant | `codevertex` | `is_platform_owner = true` |
| Real client | `urban-loft` (Urban Loft Cafe) | Hospitality only — hotel, bar, grill, cafe |
| Urban Loft admin | `admin@theurbanloftcafe.com` | `admin` role on `urban-loft` |
| Urban Loft outlet | BUSIA / hospitality / is_hq=true | Single outlet |
| **Demo tenant** | `codevertex-demo` | Cross-platform demo — all 6 use-cases |
| Demo admin | `admin@demo.codevertexafrica.com` | `admin` role on `codevertex-demo` |
| Demo outlets | HOSP/hospitality, RETAIL/retail, QSR/quick_service, PHARMA/pharmacy, SVC/services, LOGIS/logistics | One outlet per use case |
| Demo staff | `manager/cashier/waiter/kitchen/bar/receptionist @demo.codevertexafrica.com` | POS PIN staff for demo |
| OAuth clients | `pos-ui`, `inventory-ui`, `ordering-ui`, `auth-ui`, etc. | Pre-registered for SSO |

---

## Deployment

- Docker container deployed via ArgoCD to Kubernetes
- Helm values: `devops-k8s/values/auth-api-values.yaml`
- Environment variables from K8s secrets
- PostgreSQL (managed), Redis (managed), NATS JetStream (cluster)
- Horizontal scaling via HPA
- Health checks: `/healthz` (liveness), `/readyz` (readiness)
- Prometheus metrics: `/metrics`
