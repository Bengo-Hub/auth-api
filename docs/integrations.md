# Auth Service - Integration Guide

## Overview

The Auth Service is the central identity provider for all Codevertex services. This document details all integration points, protocols, data flows, and implementation guidelines for services integrating with auth-service.

---

## Table of Contents

1. [Integration Patterns](#integration-patterns)
2. [Internal Codevertex Service Integrations](#internal-codevertex-service-integrations)
3. [External Third-Party Integrations](#external-third-party-integrations)
4. [User & Tenant Synchronization](#user--tenant-synchronization)
5. [Event-Driven Architecture](#event-driven-architecture)
6. [Integration Security](#integration-security)
7. [Error Handling & Resilience](#error-handling--resilience)

---

## Integration Patterns

### 1. OAuth2/OIDC Provider Pattern

**Use Case**: Services requiring SSO authentication and authorization

**Flow**:
1. User initiates login from service frontend
2. Frontend redirects to auth-service `/authorize` endpoint
3. Auth-service handles authentication (local, social, MFA)
4. Auth-service redirects back with authorization code
5. Frontend exchanges code for tokens via `/token` endpoint
6. Service validates tokens using JWKS or introspection

**Endpoints**:
- `GET /authorize` - Authorization endpoint
- `POST /token` - Token exchange endpoint
- `GET /.well-known/openid-configuration` - Discovery document
- `GET /.well-known/jwks.json` - Public keys for JWT validation

### 1.1. Tenant Membership Validation (March 20, 2026)

The `/authorize` endpoint validates that the authenticated user has a `TenantMembership` for the requested `?tenant=` slug before issuing an authorization code. Members of the platform tenant (`codevertex`) bypass this check for ANY tenant — the check is membership-based, not claim-based, so it works even when the session token was minted in another tenant's context.

**Wrong-organisation recovery (July 14, 2026):** when the user is NOT a member of the requested tenant, `/authorize` no longer bounces `error=access_denied` back to the client callback (a dead-end the service UIs could not recover from). Instead it 302-redirects to the auth-ui organisation picker:

```
{AUTH_UI_URL}/select-organisation?return_to=<full authorize URL>&tenant=<requested slug>
```

The picker (auth-ui) lists the session user's organisations via `GET /api/v1/auth/me/memberships` (session-cookie authenticated), rewrites the tenant slug everywhere in the authorize URL (the `tenant` param and the `redirect_uri` path segment), and re-enters the flow. It also offers "Use a different account" (POST logout, then login with the original `return_to`). A 403 `access_denied` JSON response remains only as a fallback when the auth-ui URL cannot be built.

The `/token` endpoint also validates tenant membership when a specific tenant was requested in the authorization code metadata. Returns `access_denied` instead of silently falling back to another tenant. The REST `POST /auth/login` applies the same platform-owner bypass, so platform staff can sign in with credentials at any tenant's login screen. Unauthenticated `/authorize` no longer defaults the login tenant to `codevertex-demo` — with no `?tenant=`, login resolves the user's primary tenant.

### 1.2. Customer-facing apps join people to the tenant (October 13, 2026)

Staff apps (POS, inventory, treasury...) still need an invite. Apps whose users are a tenant's
customers carry `metadata.self_signup_role` on their OAuthClient row, seeded in
`cmd/seed/seed_users.go`:

| Client | Role |
|--------|------|
| `ordering-ui` | `customer` |
| `rider-app` | `driver` (not dispatchable until logistics approves the rider's KYC) |
| `codevertex-website` | `student` (Digitika, platform tenant) |
| `projects-portal` | `client` (projects client portal, sprint 14, 2026-11-17) |

`projects-portal` is a public PKCE client on the projects host. Its callbacks are
`https://projects.codevertexafrica.com/portal/auth/callback` and
`https://projects.codevertexafrica.com/{slug}/portal/auth/callback` (plus the localhost:3000
forms), set by the OAuth client metadata `callback_path: /portal/auth/callback`. The tenant
redirect sync (`SyncTenantRedirectURIs`) and the seed's backfill add a new or renamed tenant's
callback under that path (`auth.CallbackPath`); every other client keeps `/auth/callback`. The
`client` role is scoped to projects in the role catalogue and carries only the auth.*
self-service codes, so a client's `user_services` is projects alone. It is not a staff role:
projects-api maps it to its portal-only role, which shows nothing until the firm invites that
email to a project.

When a person with no membership in the requested tenant signs in through one of these apps,
auth-api adds the membership with that role and publishes `auth.user.created`, instead of
showing the organisation picker. This happens on `POST /auth/login` (the UI sends `client_id`),
on `/authorize` for an existing session, and on Google, GitHub, Microsoft and TikTok sign-in (the
client id travels in the OAuth state). Existing memberships are never changed. The code is
`internal/services/auth/self_service_join.go`.

`POST /auth/register` into an existing tenant accepts only self-service roles (`member`,
`customer`, `student`, `parent`, `driver`, `client`) and answers `403 role_not_allowed` for anything else.
Before this, a signup could ask for any role, including `admin`. With no role requested, a
customer-facing app's `self_signup_role` applies.

`POST /api/v1/s2s/tenants/{tenant_id}/members` takes `skip_welcome: true` for callers that send
their own onboarding email (Digitika student and parent accounts); notifications-api then skips
`auth/welcome`.

`POST /api/v1/s2s/tenants/{tenant_id}/members/{user_id}/app-access` with `{service, return_to, email?}` opens an
app to a member next to the apps they have, and answers `{user_id, email, claimed, set_password_url, expires_at}`
(2027-01-02). The app writes to the person itself, in its own words; erp-api does this for staff self-service. An
account is *claimed* once its person signed in with a password of their own. Only an unclaimed account gets a
link: once, 72 hours, on the accounts site, going on to `return_to` (a page on one of our apps), and a new link
ends the earlier one. An administrator never gets one this way. `email` corrects the address of an unclaimed
account that is in no other company (`409 email_taken`, `409 shared_account`). A member who is invited or
suspended answers 409. The caller must show the link to nobody but the person. The member list (`GET
/api/v1/s2s/{tenant}/users`) says for each member whether the account is `claimed`.

`POST /api/v1/s2s/tenants/{tenant_id}/members/{user_id}/portal-password` reissues the temporary
password of a student or parent account, so an owning service can resend credentials that never
reached the person. It returns `{user_id, temp_password}` once. It only works while the person is
still on the temporary password (`must_change_password`) and every role on the membership is
`student` or `parent`. Staff or mixed-role accounts answer `403`, an account the person already
took over answers `409 already_claimed` (use the password reset email then), and a user outside
the tenant answers `404`. Digitika's "Resend access" action is the caller.

Password reset (`POST /auth/password-reset/request`) no longer needs a membership in the
requested tenant. The reset goes out under that tenant when the person belongs to it, else
under their own tenant, and the accounts reset link carries `tenant` for branding.

### 2. JWT Validation Pattern

**Use Case**: Services validating tokens on each request

**Implementation**:
- Services cache JWKS from `/.well-known/jwks.json`
- Validate JWT signature using cached public keys
- Extract claims (user_id, tenant_id, scopes, roles)
- Use claims for authorization decisions

### 3. Webhook Pattern

**Use Case**: Synchronizing user/tenant data changes

**Events Published**:
- `auth.user.created` - New user created
- `auth.user.updated` - User profile updated
- `auth.user.deactivated` - User deactivated
- `auth.user.locked` - User account locked
- `auth.tenant.created` - New tenant created
- `auth.tenant.updated` - Tenant updated
- `auth.tenant.synced` - Tenant metadata synced
- `auth.tenant.merge.requested` - A merge asks each service to run its step (see "Merge events")
- `auth.outlet.created` - New outlet created
- `auth.outlet.updated` - Outlet updated
- `auth.outlet.synced` - Outlet metadata synced

**Events Consumed** (for tenant merges): `<service>.tenant.merge.completed` and
`<service>.tenant.merge.failed`, queue `auth-tenant-merge`.

**Events consumed from HR** (2026-12-30): `erp.employee.upserted`, durable `auth-erp-employment`
(`internal/platform/events/employment_subscriber.go`). I act only on an event with
`exit_changed: true`, so a changed name or staff number does nothing here.

| What HR recorded | What happens to the login |
| --- | --- |
| The person left | The membership of that company becomes `exited`, their sessions there end, and they cannot sign in to it again. An account that belongs to this company alone becomes `inactive` and `auth.user.deactivated` goes out with reason `left_company`, so every service closes its own copy |
| The person left, but also works or shops elsewhere | Only this company is closed to them |
| The person is the company's only active admin | Nothing changes and I log a warning, because closing it would lock the whole company out |
| The person was taken back | The membership is active again and `auth.user.updated` goes out with status `active` |

A membership an admin suspended by hand is never reopened by HR.

### 4. REST API Pattern

**Use Case**: Direct user/tenant lookup, admin operations

**Endpoints**:
- `GET /api/v1/users/{id}` - Get user details
- `GET /api/v1/tenants/{id}` - Get tenant details
- `GET /api/v1/tenants/marketplace` - Public directory of live customer tenants (active, not demo, not the platform tenant), safe fields only, ranked by plan tier, paginated with a real `total`. `?use_case=` keeps one vertical; `?use_cases=a,b,c` (2026-10-27, at most 50) keeps tenants with any of these, matched in SQL on `use_case` or inside `use_cases[]`. The ordering storefront passes the verticals it can show, so it no longer pulls a pool and filters it.
- `GET /api/v1/tenants/by-slug/{slug}` - Get tenant by slug (public, no auth; returns id, name, slug, status, metadata for tenant auto-discovery and branding; metadata may include primary_color, logo_url, etc.). Since 2026-10-17 `logo_url` and the service icons in `metadata.service_branding` are public links on the shared object storage (`https://media.codevertexafrica.com/auth/<tenant_id>/logos/...`); uploads still arrive as data: URIs, are validated and compressed (`internal/pkg/imageutil`), stored (`handlers/tenant_media.go`) and a replaced image is deleted once no tenant links to it. Logos stored inline before are moved once in the background at startup, with `auth.tenant.updated` published and the shared tenant cache dropped for each. `GET /api/v1/tenants/{slug}/logo` keeps redirecting older links. Profile pictures (`PATCH /api/v1/auth/me`, `profile.profile_picture_url`) follow the same path under `auth/users/<user_id>/avatars/profile/` (512 px, compressed; before, any size was stored inline); a replaced picture is deleted, and inline pictures are moved once at startup.
- `GET /api/v1/s2s/{tenant}/tax-identity` - For services only (`X-API-Key`), by slug or id: `{tenant_id, slug, name, tax_pin, vat_registered}`. The public lookups have carried no tax PIN since 2026-11-09, because the PIN of a sole trader identifies a person, so a service that prints it on papers reads it here (2027-01-02, erp-api: P9 cards, payslips, letters). `tax_pin` is empty while nobody has entered it. Signed-in members read and change it with `GET` and `PUT /api/v1/admin/tenants/{tenant_id}`; each change publishes `auth.tenant.updated`.
- `POST /api/v1/tenants` - Create tenant (public, for tenant auto-discovery, accepts `id` field for matching UUIDs across services)
- `GET /api/v1/auth/me` - Get current user profile (requires JWT). Returns user fields plus **`roles`** (string[]) and **`permissions`** (string[]) for RBAC. Frontends should call this with TanStack Query (or equivalent) and a short TTL (e.g. 5 min), and use roles/permissions for nav visibility, route protection, and 404/unauthorized pages. Permission codes follow the model `resource:action` (e.g. `orders:read`, `orders:read_own`, `menu:change`). See §8 in shared-docs/mvp-critical-path.md.
- `POST /api/v1/introspect` - Token introspection
- `POST /api/v1/revoke` - Token revocation

### 5. API Key Validation Pattern

**Use Case**: Service-to-service authentication without JWT tokens

**Endpoint**: `GET /api/v1/admin/api-keys/validate`

**Request**:
```
GET /api/v1/admin/api-keys/validate
X-API-Key: bng_xxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

**Response** (200 OK):
```json
{
  "client_id": "api-key-uuid",
  "tenant_id": "tenant-uuid",
  "scopes": ["read:orders", "write:inventory"],
  "service": "ordering-service"
}
```

**Error Responses**:
- `401 Unauthorized` - Invalid or missing API key
- `401 Unauthorized` - Expired API key
- `403 Forbidden` - IP not in whitelist

**Implementation in other services**:
```go
import authclient "github.com/Bengo-Hub/shared-auth-client"

// Create API key validator
apiKeyValidator := authclient.NewAPIKeyValidator(
    os.Getenv("AUTH_SERVICE_URL"),
    nil, // uses default HTTP client
)

// Create dual-auth middleware
authMiddleware := authclient.NewAuthMiddlewareWithAPIKey(
    jwtValidator,
    apiKeyValidator,
)

// Apply to routes
r.Use(authMiddleware.RequireAuth)
```

### 6. API Key Management

**Use Case**: Creating and managing service API keys

**Endpoints** (require admin JWT):
- `POST /api/v1/admin/api-keys` - Create new API key
- `GET /api/v1/admin/api-keys` - List API keys for tenant
- `DELETE /api/v1/admin/api-keys/{id}` - Revoke API key

**Create Request**:
```json
{
  "name": "ordering-service-prod",
  "service": "ordering-service",
  "scopes": ["read:users", "read:tenants"],
  "expires_in": 365
}
```

**Create Response** (key shown only once):
```json
{
  "id": "api-key-uuid",
  "name": "ordering-service-prod",
  "key": "bng_xxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "key_prefix": "bng_xxxx",
  "service": "ordering-service",
  "scopes": ["read:users", "read:tenants"],
  "expires_at": "2027-01-18T00:00:00Z",
  "created_at": "2026-01-18T00:00:00Z"
}
```

**Security Notes**:
- API keys are hashed with SHA-256 before storage
- Plain text key is only returned on creation
- Keys can have IP whitelists for additional security
- Keys can be scoped to specific permissions
- Keys can have expiration dates

---

## Internal Codevertex Service Integrations

### Ordering-Backend

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- User authentication for cafe orders
- Tenant/outlet context for multi-tenant operations
- User profile sync for customer accounts

**Events Consumed**:
- `auth.user.created` - Create customer account
- `auth.user.updated` - Update customer profile
- `auth.tenant.synced` - Sync tenant metadata

**Events Published**: None (auth-service is publisher)

**REST API Usage**:
- JWT validation on protected routes
- User lookup for order attribution
- Tenant lookup for outlet routing

### Logistics Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Rider/driver authentication
- Fleet member identity verification
- Tenant context for dispatch operations

**Events Consumed**:
- `auth.user.created` - Create rider profile reference
- `auth.user.updated` - Update rider identity
- `auth.tenant.synced` - Sync tenant/outlet metadata

**REST API Usage**:
- JWT validation for API requests
- User lookup for fleet member verification

### Treasury App

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- User authentication for financial operations
- Tenant context for multi-tenant accounting
- Subscription billing integration

**Events Consumed**:
- `auth.user.created` - Create financial user profile
- `auth.tenant.created` - Initialize tenant billing
- `auth.tenant.updated` - Update subscription context

**Events Published**: None (auth-service is publisher)

**REST API Usage**:
- JWT validation for payment operations
- Tenant lookup for invoice generation
- Usage metering for premium auth features

### Projects Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- User authentication for project management
- Team member identity verification
- Tenant context for project isolation

**Events Consumed**:
- `auth.user.created` - Create project team member
- `auth.user.updated` - Update team member profile
- `auth.tenant.synced` - Sync tenant metadata

**REST API Usage**:
- JWT validation for API requests
- User lookup for team assignments

### Notifications Service

**Integration Type**: Events + REST

**Use Cases**:
- User lookup for notification delivery
- Tenant context for notification routing
- OTP delivery for MFA

**Events Consumed**: None (auth-service publishes events)

**Events Published**: None (auth-service is publisher)

**REST API Usage**:
- User lookup for email/phone delivery
- Tenant lookup for notification preferences
- `GET /api/v1/s2s/tenants/reach?purpose=broadcast` (platform greetings and notices) and
  `GET /api/v1/s2s/{tenant}/billing-contact` (bills over WhatsApp), both on the internal key
- The reach answer also names the people who run each business (`people`, owners first). A business
  that is one person (a Forever Business Owner) signs its messages with that name, and MarketFlow
  matches it when a customer types who they want to talk to (28 Dec 2026).

**Who a business's messages go to (23 Dec 2026).** Both endpoints rank the tenant's members with
`businessAdminRank`: the owner first (an `owner` role, or a tenant `superuser` who is not platform
staff), then the admins (`admin`, `*_admin`). Platform staff are platform owners by their
`codevertex` membership (`platformowner.HasRole`); their superuser role on a client tenant is
support access, so they never receive the business's messages. Before this date every superuser
was left out, and The Nook's owner, whose only role there is superuser, got neither greetings nor
bills. If the staff lookup fails, every superuser counts as staff for that request.

Broadcast phones, in order: the owners' and admins' proven numbers, the tenant's contact phone
(column, then `whatsapp_number`, `contact_phone`, `phone` in its metadata), the main outlet's phone,
then the owners' and admins' unproven numbers (unverified phones, profile phone) marked
`verified: false`. Emails stay verified only. notifications-api adds MarketFlow's business WhatsApp
number when none of these exists (see notifications-api `docs/occasions.md`).

### POS Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Cashier authentication
- Device registration
- Tenant/outlet context

**Events Consumed**:
- `auth.user.created` - Create POS user role
- `auth.outlet.synced` - Sync outlet metadata

**REST API Usage**:
- JWT validation for POS operations
- Device registration with user context

### Inventory Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Warehouse manager authentication
- Tenant context for inventory isolation

**Events Consumed**:
- `auth.user.created` - Create inventory user
- `auth.tenant.synced` - Sync tenant metadata

**REST API Usage**:
- JWT validation for inventory operations

### ERP Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Employee authentication
- Organizational structure sync
- Tenant context

**Events Consumed**:
- `auth.user.created` - Create ERP employee
- `auth.user.updated` - Update employee identity
- `auth.tenant.synced` - Sync tenant metadata

**REST API Usage**:
- JWT validation for ERP operations
- User lookup for employee records

### IoT Service

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Device administrator authentication
- Tenant context for device isolation

**Events Consumed**:
- `auth.user.created` - Create IoT admin user
- `auth.tenant.synced` - Sync tenant metadata

**REST API Usage**:
- JWT validation for device management

### TruLoad Backend

**Integration Type**: OAuth2/OIDC + Events + REST

**Use Cases**:
- Officer authentication
- Station context
- User identity sync

**Events Consumed**:
- `auth.user.created` - Create officer profile
- `auth.user.updated` - Update officer identity

**REST API Usage**:
- JWT validation for weighing operations
- User lookup for officer attribution

**Note**: TruLoad integrates only with auth-service and notifications-service. No treasury integration.

### Maskani API (property platform, added 2026-10-08)

**Integration Type**: OAuth2/OIDC + phone code sign-in + S2S + Events

- Staff sign in through SSO with the public client `maskani-ui` (`maskaniapp.codevertexafrica.com`).
- Each estate or building is an outlet with use case `property` (applicable service `maskani-api`).
- Owners and occupants sign in with a phone code:
  - `POST /api/v1/auth/phone/otp/request` `{tenant_slug, phone, channel?}` always answers
    `{sent: true}`. A code is sent only when the E.164 phone is on file (`user_phones`) for an
    active member of that tenant, so the endpoint cannot create accounts or reveal which numbers
    exist. The answer never says which channel was used, for the same reason.
  - `POST /api/v1/auth/phone/otp/verify` `{tenant_slug, phone, code, client_id}` returns the
    standard token pair. It marks the phone verified only when the account has no real email, because
    the code may otherwise have been read in the mailbox, which proves the account and not the phone
    (1 January 2027; before that an emailed code verified any number on the account). An owner with an
    email proves the phone in Account. The phone code counts as the second factor
    (2026-12-03), so an account with an authenticator app is not asked for it.
  - Codes use the email code engine: SHA-256 hash in Redis, 5 minute expiry, 5 attempts per
    code, 5 sends per phone per 10 minutes, plus the sensitive IP limit on the routes.
  - Delivery (2026-10-08): email first, WhatsApp as the fallback. `auth.user.otp.requested`
    always carries `phone` and `purpose: phone_login`. When the member has a real email (not a
    placeholder) and the request did not ask for `channel: "whatsapp"`, the event also carries
    `login_email` and `channel: "email"`, and notifications-api sends the `auth/otp_verification`
    email. Otherwise `channel` is `"whatsapp"` and it sends the `auth_otp` AUTHENTICATION template
    (copy-code button) from the tenant's own number. The portal offers "Send it on WhatsApp instead"
    on the code screen, which re-requests with `channel: "whatsapp"`.
  - No WhatsApp number or credits (owner, 1 January 2027): a WhatsApp code needs the tenant's own
    connected number and "Login and verification codes" credits. Without them notifications-api sends
    the same code to `code_email`, and without that field it sends nothing and tells the tenant's
    admin, at most once a day. `code_email` is the sign-in email for a phone sign-in, and the
    recovery email (else the verified sign-in email) for a second step, a recovery code and a
    security proof. It is never set for a code that proves a new phone (sign-up, adding a number, a
    new recovery phone), because an email proves nothing about the phone.
  - Email is the weaker channel: NIST SP 800-63B-4 (26 August 2025) does not accept it for
    out-of-band authentication. Email codes were already the first choice for a phone sign-in, so the
    fallback lowers nothing for these accounts; passkeys and authenticator apps stay the stronger
    options.
  - A phone receives a code only after the estate has invited that party (maskani
    `POST /parties/{id}/invite` creates the member and its phone). An uninvited number gets the
    same `{sent: true}` and no message, which looks like a delivery failure when testing.
- `POST /api/v1/s2s/tenants/{tenant_id}/members` accepts phone-only members (`phone`, `name`,
  `roles`). An account already holding the phone is reused; otherwise one is created with a
  `p<digits>@placeholder.local` email, a random unrevealed password and the phone as its primary
  `user_phones` row.
  - When `email` matches an existing account, `phone` is attached to that account as long as no
    other account holds it (2026-10-08), so an owner invited with both can sign in with a phone code.
  - `merge_roles: true` adds the roles to an existing membership instead of replacing them. Maskani
    owner invites send it, so inviting someone who is already staff keeps their staff roles. The
    `auth.user.created` event then carries the full role list.
- Demo: the `codevertex-demo` seed has the `demo-estate` outlet (code `SHABA`, use case
  `property`) and five estate staff with property-specific roles (`estate.*@demo...`), listed in
  maskani-api `docs/demo-guide.md`.

---

### Hadia API (gift registry, added 2026-11-03)

**Integration Type**: OAuth2/OIDC (PKCE) + phone code sign-in with self-signup + S2S role push

- Tenant `hadia` (`hadiafrica.com`) is seeded only when `SEED_HADIA_TENANT=true`
  (`cmd/seed/seed_tenants.go`). The seed runs on every deploy and this tenant turns on phone
  self-signup, so production leaves the flag off until Hadia goes live; local and staging set it.
- Public client `hadia-ui` with redirect URIs
  `https://hadiafrica.com/auth/callback`, `https://staging.hadiafrica.com/auth/callback` and
  `http://localhost:3030/auth/callback` (seed, `cmd/seed/seed_users.go`).
- Phone self-signup (platform task A1): the same `/api/v1/auth/phone/otp/request` and `/verify`
  routes, code engine, rate limits and channels as the Maskani phone sign-in. A tenant opts in
  through its metadata:
  - `phone_self_signup: true` turns it on. Without it the routes keep the members-only rule.
  - `self_signup_role` is the new member's role; only self-service roles are honoured and
    `customer` is the default.
  - `self_signup_services` is the list set on the new membership's `services`, so the token's
    `user_services` claim carries `hadia` (within the plan; see `internal/services/access`).
- With the opt-in, a phone on no account receives a code on WhatsApp (`purpose: phone_login`,
  `signup: true`, a fresh aggregate id per send). Nothing is created until the code is verified;
  `/verify` then creates the phone-only account (placeholder email, verified primary phone, no
  password), the membership with the role and services, publishes `auth.user.created` and returns
  the standard token pair. A verified phone on an account from another tenant joins the tenant the
  same way; an unverified phone, and a membership in any other status (suspended, removed), still
  get the neutral answer. `/request` answers `{sent: true}` in every case.
- Abuse controls (review 2026-11-04): `signup_otp_per_minute` (default 30) caps codes per
  minute the tenant sends to phones that may sign up, across all numbers, and that count and the
  per-number count fail closed when Redis errors (the answer stays `{sent: true}`, nothing is
  sent); member sign-in codes are unchanged. `signup_phone_prefixes` (Hadia: `["+254"]`) limits
  which numbers may sign up. A phone row that was attached to some account without proof (never
  verified, never primary) does not lock the real holder out: once the holder proves the number,
  a new account takes it and the unproven row is deleted in the same transaction.
- The phone code is the second factor (owner decision, 2026-12-03): an account with an
  authenticator app that signs in or joins by phone code is not asked for the authenticator code,
  and the session records `amr` `otp` and `mfa`.
- Authenticator fallback (2026-12-03): when the WhatsApp code does not arrive, hadia-ui offers
  `POST /api/v1/auth/phone/totp/verify` `{tenant_slug, phone, totp_code, client_id}`. It returns
  the standard token pair (`amr` `totp`, `mfa`) for a member with an authenticator; an unknown
  phone, a member without one and a wrong code all get the same 401 `invalid_totp`, and 5 wrong
  codes per phone in 10 minutes answer 429.
- Recovery phone and default method (2026-12-03): a phone sign-in in a phone self-signup tenant
  makes a verified phone the account's `recovery_phone` and, when the account chose no default and has no
  authenticator, its `mfa_default_method` (`phone`). This covers the sign-up phone, the phone staff
  put on an owner's registry account (verified at the first phone sign-in of an owner without an
  email, in Account for the others), and older
  accounts on their next sign-in. Owners change these in the accounts app, Profile, Security tab;
  hadia-ui links there.
- Owner routes in hadia-api also need the tenant's plan to carry the `hadia` service tag
  (`RequireServiceAccess("hadia")` reads the plan tags); that plan is subscriptions-api task P1.
- Staff roles `hadia_admin`, `hadia_finance`, `hadia_support` (scope `hadia`) are seeded with
  auth.* self-service permissions; hadia-api owns their `hadia.*` codes and pushes the catalogue
  through `POST /api/v1/s2s/roles/sync` on every start.
- MFA for staff (platform task A2, NFR-06): the tenant seed sets `mfa_policy` to those three roles
  once (a platform owner can change it later on the tenant's sign-in security screen; a reseed
  keeps the edit). A staff member signs in with an authenticator code and the token's `amr`
  contains `mfa`; one without an authenticator gets an enrolment-only token (no roles,
  `aud: mfa-enrollment`) that opens only the authenticator setup. hadia-api gates staff routes on
  `amr` containing `mfa`. The contract is in `docs/developer-api.md`.

---

## External Third-Party Integrations

> **For step-by-step setup of each OAuth provider console (Google Cloud, Azure AD, GitHub), see [oauth-setup.md](./oauth-setup.md).**

### Google OAuth

**Purpose**: Social login via Google accounts

**Configuration**:
- Client ID: Stored encrypted in `IntegrationConfig.encrypted_credentials` (platform-level, `tenant_id=NULL`)
- Client Secret: Stored encrypted at rest (AES-256-GCM)
- Production redirect URI: `https://sso.codevertexafrica.com/api/v1/auth/oauth/google/callback`
- Local dev redirect URI: `http://localhost:8080/api/v1/auth/oauth/google/callback`

**Flow**:
1. User clicks "Sign in with Google"
2. Redirect to Google OAuth consent screen
3. User authorizes
4. Google redirects with authorization code
5. Exchange code for access token
6. Fetch user profile from Google
7. Create/link user identity (JIT provisioning — see [architecture.md](./architecture.md))
8. Issue first-party JWT tokens

### Microsoft OAuth

**Purpose**: Social login via Microsoft 365 accounts

**Configuration**:
- Client ID: Stored encrypted in `IntegrationConfig.encrypted_credentials`
- Client Secret: Stored encrypted at rest (AES-256-GCM)
- Tenant ID: Stored with credentials (`"common"` for multi-tenant personal + work accounts)
- Production redirect URI: `https://sso.codevertexafrica.com/api/v1/auth/oauth/microsoft/callback`
- Local dev redirect URI: `http://localhost:8080/api/v1/auth/oauth/microsoft/callback`

**Flow**: Similar to Google OAuth

### GitHub OAuth

**Purpose**: Developer login via GitHub accounts

**Configuration**:
- Client ID: Stored encrypted in `IntegrationConfig.encrypted_credentials`
- Client Secret: Stored encrypted at rest (AES-256-GCM)
- Production redirect URI: `https://sso.codevertexafrica.com/api/v1/auth/oauth/github/callback`
- Local dev redirect URI: `http://localhost:8080/api/v1/auth/oauth/github/callback`

**Flow**: Similar to Google OAuth

### TikTok Login Kit

**Purpose**: "Login with TikTok" for customers and creators (TikTok for Developers app "Markeflow by Codevertex", Login Kit for Web)

**Configuration**:
- Client Key and Client Secret: stored encrypted in `IntegrationConfig.encrypted_credentials` under `client_key`, `client_secret` and `redirect_url`, platform scope only, entered in auth-ui Identity Providers
- Production redirect URI: `https://sso.codevertexafrica.com/api/v1/auth/oauth/tiktok/callback`
- Scope: `user.info.basic`

**Flow**: Same state, membership, 2FA and session rules as Google. TikTok returns no email, so the account is found by `open_id`. A first-time TikTok sign-in creates an account with a `tiktok-<hash>@placeholder.local` address, and the verify-email dialog asks for a real one. An existing account uses TikTok by linking it under Account settings, Sign-in methods. Setup details are in [oauth-setup.md](./oauth-setup.md#tiktok-login-kit-setup); matching and linking rules for every provider are in [oauth-setup.md](./oauth-setup.md#account-matching-and-linking).

### Apple Sign In

**Purpose**: Social login via Apple ID

**Status**: Planned for future implementation

**Configuration**:
- Service ID: Stored in encrypted configuration (Tier 1)
- Private Key: Stored encrypted at rest
- Team ID: Stored in configuration

---

## User & Tenant Synchronization

### Synchronization Architecture

**Principle**: Auth-service is the source of truth for user identity and authentication. Services maintain local user tables for app-specific data (roles, permissions, preferences) but sync identity data from auth-service.

**Identity Data (Synced from Auth-Service)**:
- Email
- Phone
- Password hash (managed by auth-service)
- Account status (active, locked, deactivated)
- MFA settings
- Session data

**App-Specific Data (Managed Locally)**:
- Service-specific roles
- Service-specific permissions
- App preferences
- Work assignments (shifts, stations, projects)
- Service-specific metadata

### Synchronization Methods

#### 1. Event-Driven Sync (Preferred)

**Webhook Events**:
- `auth.user.created` - Trigger local user creation
- `auth.user.updated` - Update local user identity fields
- `auth.user.deactivated` - Deactivate local user
- `auth.user.locked` - Lock local user access

**Implementation**:
```go
// Webhook handler in downstream service
func (h *WebhookHandler) HandleAuthUserCreated(ctx context.Context, event AuthUserCreatedEvent) {
    // Create local user with app-specific defaults
    user := &User{
        AuthServiceUserID: event.UserID,
        Email: event.Email,
        Phone: event.Phone,
        Status: "active",
        AppSpecificRole: "default_role",
    }
    h.db.CreateUser(ctx, user)
}
```

#### 2. Periodic Sync (Fallback)

**Schedule**: Every 15 minutes

**Process**:
1. Query auth-service for users updated since last sync
2. Update local user records
3. Mark sync status and timestamp

**Use Case**: Recovery from missed events, initial sync

#### 3. On-Demand Sync

**Trigger**: User lookup with stale data

**Process**:
1. Check local user sync status
2. If stale (>1 hour), fetch from auth-service
3. Update local record
4. Return to caller

### Tenant Synchronization

**Events**:
- `auth.tenant.created` - New tenant created
- `auth.tenant.updated` - Tenant updated
- `auth.tenant.synced` - Tenant metadata synced

**Data Synced**:
- Tenant ID
- Tenant slug (canonical identifier)
- Tenant name
- Tenant status
- Tenant metadata

**Outlet Synchronization**:
- `auth.outlet.created` - New outlet created
- `auth.outlet.updated` - Outlet updated
- `auth.outlet.synced` - Outlet metadata synced

---

## Service role catalogues (2026-12-03)

Each service owns its roles and permissions. auth keeps a copy of each role (a `Role` row), so the
Team screens can offer it and the access resolver knows which service it belongs to.

**Push:** `POST /api/v1/s2s/roles/sync` with `X-API-Key: {INTERNAL_SERVICE_KEY}`.

```json
{
  "service": "projects",
  "complete": true,
  "roles": [
    {"role_code": "project_manager", "name": "Project manager", "description": "Runs projects",
     "scope": "projects", "permissions": ["projects.tasks.manage"], "customer": false}
  ]
}
```

- `complete: true` means the list is the whole catalogue (startup and change syncs). Without it a
  push only adds roles. Every Go service now pushes complete catalogues; pos-api re-pushes its whole
  catalogue (custom roles included) when a custom role changes.
- `permissions` and `customer` are optional. They are recorded with the push and never become
  `RolePermission` rows, so a push never changes what a JWT carries. auth's `CUSTOMER_ROLES`
  decides who is a customer; a role a service flags differently shows in the unused-role report.
- The upsert is by `role_code`, so a repeated push creates nothing. A core role (`CORE_ROLES`, the
  wildcard roles, the platform owner roles) and a role another service scope already owns are left
  as they are and come back in `conflicts`. erp-api's push used to re-tag the core `staff` role to
  scope erp on every start.
- The answer is `{"synced": true, "count": n, "conflicts": [...]}`.
- Each push is recorded as an audit row (`auth.roles.service_synced`, resource `service`, id the
  service). auth's own seed records its catalogue the same way as `auth-seed`.

**Who pushes, and when:**

| Service | SSO codes | Trigger |
|---|---|---|
| projects-api | `projects_admin`, `project_manager`, `projects_member`, `projects_viewer`, `client` (customer) | startup, bounded retries |
| treasury-api (Books) | `finance_admin`, `treasury_accountant`, `treasury_cashier`, `treasury_approver`, `treasury_viewer` | startup, bounded retries |
| truload-backend | `truload_<role code>` for every active role except SUPERUSER and MIDDLEWARE_SERVICE; the transporter roles are customer roles | startup and every role change, bounded retries |
| logistics-api | `logistics_admin`, `dispatcher`, `driver` | startup, bounded retries |
| maskani-api | `maskani_*` (admin, manager, finance, sales, caretaker, security, viewer; owner, occupant, vendor and guard are customer roles) | startup, bounded retries |
| pos-api | every global system role except `admin` and `manager`, plus every tenant's custom role | startup and every custom role create, rename or delete, bounded retries |
| inventory-api | `warehouse_manager`, `stock_clerk` | startup, bounded retries |
| library-api | `library_admin`, `library_staff`, `library_member` (customer) | startup, bounded retries |
| marketflow-api | `marketflow_admin`, `marketflow_member`, `marketflow_reviewer` | startup, bounded retries |
| hadia-api | `hadia_admin`, `hadia_finance`, `hadia_support`, `hadia_staff` | startup, bounded retries |
| erp-api | the built-in erp roles (`erp_admin`, `ceo`, `cto`, the HR, ICT, finance and operations roles, `staff`) | server startup (moved from `cmd/seed` on 2026-12-03), bounded retries |
| notifications-api | `notifications_admin`, `operator` | startup, bounded retries |

"Bounded retries" is the shared `internal/rolesync` package every Go service copies unchanged: 6
attempts, 15 s per call, exponential backoff with equal jitter from 2 s capped at 2 minutes; 408,
429, 5xx and network errors retry, other 4xx do not; after the last attempt an error is logged and
startup never waits.

ordering-backend and notifications-api decide access from the JWT's permissions first and only fall
back to their own roles when the token carries none, so a role pushed without auth permission links
would grant nothing there. ordering's access comes from the `ordering.*` codes auth's seed gives its
roles. Since 2026-12-03 (item 23) auth's seed does the same for notifications: `servicePerms`
holds the `notifications.*` codes (all but the superuser-only `notifications.platform.providers`)
and `rolePerms` grants them to `notifications_admin` (all), `operator` (send, templates, providers,
delivery logs, analytics, inbox, broadcast drafts), `viewer` (read only) and `manager` (the legacy
manager tier notifications-api gives that role). `admin` and `superuser` get every code as before.
Broadcast approval, billing changes and user management stay with `notifications_admin` and
`admin`. ordering does not push; subscriptions-api's local roles gate no route, so it pushes nothing
either.

**Clean-up, platform owners only:**
- `GET /api/v1/admin/roles/unused` is the dry run. It lists, with their permission links:
  - `unused`: no service declares the role in its latest sync, no membership holds it (any
    status), no tenant or OAuth client hands it out as `self_signup_role`, and it is not protected
    (`CORE_ROLES`, `CUSTOMER_ROLES`, `PLATFORM_OWNER_ROLES`, wildcard roles);
  - `seed_only`: only auth's seed declares it; remove it from `cmd/seed` first, or it comes back;
  - `pending_service_sync`: scoped to a service that has never pushed, so it is not deletable yet.
  It also lists each service's last push, conflicts and customer-flag mismatches.
- `POST /api/v1/admin/roles/unused/delete` with `{"role_codes": [...]}` deletes those roles and
  their `RolePermission` rows in one transaction. Every code must be in `unused` at that moment;
  otherwise nothing is deleted and the 409 names each refused code and its reason. Each deleted role
  is audited as `auth.role.deleted_unused` with the permission codes it had.

---

## Tenant Backups (SSO client area)

Tenant admins back up their data from the SSO client area (2026-10-18). Decisions: on demand only
(the platform `pg_dumpall` CronJob covers disaster recovery), only the newest backup is kept per
tenant, download only (restore stays a platform-admin task).

- `POST /api/v1/admin/tenants/{tenant_id}/backup` starts a backup (202; 409 while one runs). The
  optional body `{"services": ["pos", "inventory"]}` picks services; without it every service in
  the tenant's plan is collected. A pick that is unknown or outside the plan is a 400, and a plan
  that cannot be read is a 503 (nothing starts). A run that stopped reporting for 15 minutes (its
  pod restarted) no longer blocks a new one; two pods cannot both claim a run.
- `GET /api/v1/admin/tenants/{tenant_id}/backup` returns `status` (`none`, `running`,
  `completed`, `failed`), per-service results, size, `can_download` and `partial`. Both need a
  tenant admin of that tenant (or a platform owner).
- `GET .../backup/services` lists the services a backup can collect with `entitled` per service
  (the picker); `GET .../backup/download` returns a 15-minute `download_url` and logs who asked.
  Neither status polling nor the picker mints a link.
- auth-api calls `GET /api/v1/s2s/tenant-export` on the services in `BACKUP_TENANT_SERVICES`
  (`name=base URL` or `name=base URL|tag`; the tag is the subscriptions service tag and defaults to
  the name) with `INTERNAL_SERVICE_KEY` and `X-Tenant-ID`. Only services the tenant's plan covers
  (subscriptions-api `GET /tenants/{id}/entitled-services`) are collected; the rest are reported
  `not_in_plan`. Each covered service is probed (`?probe=1`) and reported `empty` when the tenant has
  no rows; its export is checked for the summary line (`failed` when cut short). A 404 marks the
  service `unavailable`, an error marks it `failed`; the backup fails only when no service
  returned data. Up to 3 services export in parallel with a 20 minute limit each; the archive is
  capped at 2 GB.
- The archive (`<service>.jsonl.gz` per service plus `manifest.json`) is uploaded with
  `PutStream` to the private bucket at `auth/<tenant>/backups/<yyyy>/<mm>/<uuid>.zip`; the previous
  archive is deleted once the new one is saved. A failed run keeps the previous archive.
- State lives in `tenants.metadata.backup`, written with `jsonb_set` so other metadata is never
  overwritten.

## Outlet brand and sender (2026-12-23)

An outlet may carry its own brand in `metadata.brand`: `name`, `logo_url`, `colors` (`primary`,
`secondary`, `accent`), `website`, `contact_email`, `contact_phone` and `sender`. Whatever an outlet
leaves out comes from its tenant when the brand is read (`internal/services/outletbrand`), so a
tenant brand change reaches every outlet that has not set that field. Colours are inherited one by
one.

- `sender` is `inherit` (the default: a branch sends from its tenant's number and address) or `own`
  (a sub-business sends only from its own, and is "not configured" when it has none, so it never
  falls back to the parent).
- `POST` and `PUT /api/v1/tenants/{slug}/outlets/...` validate the brand (400 on an unknown field, a
  sender other than `inherit` or `own`, a colour that is not hex, a bad email or website). An
  uploaded logo is stored on the shared object storage like the tenant logo. A metadata replace that
  leaves `brand` out keeps the stored brand, and `"brand": null` clears it.
- Outlet responses carry `effective_brand`; the outlet events carry `brand`.
- `tenant_domains.outlet_id` (nullable) lets a domain serve one outlet of its tenant
  (`POST /admin/tenants/{tenant_id}/domains` body `outlet_id`; an outlet of another tenant is a 404).
  `GET /api/v1/domains/resolve?host=` then returns `outlet_id`, `outlet_code` and `brand` (the
  outlet's, or the tenant's for a whole-tenant domain).
- `GET /api/v1/tenants/by-slug/{slug}?outlet=<code>` and `by-id/{tenant_id}?outlet=<code>` add
  `outlet` `{id, code, name, brand}` for an app run for one outlet (`CODEVERTEX_OUTLET`). An unknown
  code leaves it out.

## Tenant merge (platform owners, 2026-12-23)

One business (S) becomes an outlet of another (T). Design:
`docs/superpowers/specs/2026-12-19-tenant-merge-design.md`; build plan:
`docs/superpowers/plans/2026-12-23-tenant-merge-auth.md`.

- `GET /api/v1/admin/tenants/{tenant_id}/merge/preview?into=<tenant id or slug>&services=treasury,marketflow`
  is the dry run, for platform owners only. It writes nothing but one audit row
  (`auth.tenant_merge.previewed`, with the blocker codes and never a tax PIN). It returns the outlets
  S becomes (a `MAIN` code, or one T already uses, becomes S's slug in capitals, `THE-NOOK`, then
  `-2`), the planned brand with `sender: own`, the people (`join` or `gain_outlet`, and `role_lower`
  when T's role ranks below S's), the counts of apps, OAuth clients, integrations and domains to
  re-point, the plan check, the tax PIN check (`on_file` or `missing` only), the services S
  subscribes to, and `blockers`.
- Blocker codes: `same_tenant`, `demo_tenant`, `source_merged`, `target_merged`, `merge_open`,
  `tax_pin_missing`, `tax_pin_differs`, `plan_no_room`, `plan_unverified` (the plan could not be
  read, which blocks, unlike creating one outlet).
  The report also lists `account.integrations_kept`: integrations T already has its own of, which
  stay with S.
- `tenant_merges` records each confirmed merge with its status (`requested`, `moving_account`,
  `waiting_services`, `completed`, `needs_attention`, `cancelled`) and one state per step
  (`status`, `attempts`, `rows`, `last_error`, `updated_at`). Run plan:
  `docs/superpowers/plans/2026-12-24-tenant-merge-auth-run.md`.

### Running a merge (2026-12-24)

- `POST /api/v1/admin/tenants/{tenant_id}/merge` with `{"into": "<tenant id or slug>",
  "services": ["treasury", ...], "confirm_slug": "<S's slug>"}` starts it. It runs the dry run again
  and answers 409 `merge_blocked` with the report in `details.report` when anything blocks, or 400
  `confirm_mismatch` when the typed slug is not S's. Otherwise it returns 201 `{merge, report}`.
- The account move is one transaction, under a lock on both tenant rows:
  - S's outlets move into T as the same rows, so every outlet id other services store stays valid
    and `outlet_map` is the identity. Each gets its new code and name, `is_hq: false`, and
    `metadata.brand` with the look it had in S and `sender: own`. Its other metadata keys stay.
  - People: someone already in T keeps their T roles, and gains the moved outlets only if those
    roles limit them to some outlets. Someone new joins with their S roles, keeping their home
    outlet (or S's HQ) for a floor role and their outlets (or all the moved ones) for a
    multi-outlet role. An `admin` or `superuser` of S joins as `manager` of the moved outlets,
    never tenant-wide in T (owner, 2026-12-24); the dry run shows `target_roles` and
    `admin_limited` for them. S memberships become `merged`, and a `primary_tenant_id` of S
    becomes T.
  - S's apps, integrations (except `integrations_kept`), OAuth clients and domains move to T. A
    domain that served all of S now serves S's HQ outlet.
  - S gets status `merged` and metadata `merged_into`, `merged_into_slug`, `merged_into_outlet_id`,
    `merged_at` and `merge_id`. Sign-in already refuses a tenant that is not active.
  - The merge waits for the services: `account` is done and each step is `pending`.
- `GET /api/v1/admin/tenants/{tenant_id}/merge` returns the newest merge of S. A step left
  unanswered past `MERGE_STEP_TIMEOUT` (default `30m`) shows as failed with "no answer from
  <service>".
- `POST /api/v1/admin/tenants/{tenant_id}/merge/{merge_id}/retry?service=treasury` asks one service
  again for a failed step of a merge in `needs_attention` (202; 409 `step_not_failed`; 404 for a
  merge of another business).
- The start and each retry are audited (`auth.tenant_merge.started`, `auth.tenant_merge.retried`),
  never with a tax PIN.
- `GET /api/v1/tenants/by-slug/{slug}` and `by-id/{tenant_id}` of a merged business add
  `merged_into` `{id, slug, outlet_code}`, so an app built for it switches to
  `CODEVERTEX_TENANT=<slug>` and `CODEVERTEX_OUTLET=<outlet_code>`.

### Merge events

Each service that holds S's data runs its own step when it reads the request, and answers on its
own subject.

| Subject | From | Payload |
|---|---|---|
| `auth.outlet.updated` | auth, one per moved outlet | the usual outlet payload, now with T's `tenant_id` and the outlet's `brand` |
| `auth.tenant.updated` | auth, for S | the usual tenant payload with `status: merged` and `merged_into` (T's id) |
| `auth.tenant.merge.requested` | auth, at the start and on each retry | `merge_id`, `source_tenant_id`, `source_slug`, `target_tenant_id`, `target_slug`, `outlets` `[{id, code, name}]`, `outlet_map` `{S outlet id: same id}`, `hq_outlet_id` (the outlet S as a whole became), `steps` `[{service, history}]` |
| `<prefix>.tenant.merge.completed` | each service | `merge_id`, `service`, `rows` (how many records it moved) |
| `<prefix>.tenant.merge.failed` | each service | `merge_id`, `service`, `reason` (shown to the platform owner) |

- `<prefix>` is the service's own subject prefix, the one its outbox stream already carries
  (`subscription` for subscriptions-api, `treasury`, `marketflow`, `notifications`). `service` is
  the step's name from `steps` and should always be sent; auth falls back to the prefix without it.
- `steps` names every service the request is for: `subscriptions` always, then each history
  service S subscribes to. A service acts only on its own entry, and moves S's history to T only
  when its `history` is true. A retry's request holds only the retried step.
- auth reads the results with queue `auth-tenant-merge` on core NATS. An answer for an unknown
  merge, a step that is not the merge's, or a step already done is ignored, so a handler may answer
  twice. A success that arrives after its step timed out still counts.
- The merge's own events never carry the tax PIN. The tenant event carries it as it always has,
  for treasury's issuer block.

## Tenant slug changes and OAuth redirect URIs

Sign-in to each app returns to `https://<app host>/<slug>/auth/callback`, so every OAuth client lists
that URI (plus the localhost one) for each tenant slug. When a tenant's slug changes
(`PUT /api/v1/admin/tenants/{tenant_id}`), auth-api moves the URIs in the same request:
`auth.RenameTenantRedirectURIs` adds the new slug's URIs to every client that has a production
callback host and removes the old slug's. Slugs are validated (lowercase letters, numbers, single
hyphens, 2 to 63 characters) and a slug another organization uses answers 409. If moving the URIs
fails the error is logged and the change still saves; the "Reprovision sign-in URLs" action on My
Organization (and the platform Tenants list) repairs it by calling
`POST /api/v1/admin/tenants/{tenant_id}/provision-oauth-redirects`, which the organization's own
admin may now call. Provisioning only adds, so it is safe to repeat.

---

## Event-Driven Architecture

### Event Catalog

#### User Events

**auth.user.created**
```json
{
  "event_id": "uuid",
  "event_type": "auth.user.created",
  "tenant_id": "tenant-uuid",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "user_id": "user-uuid",
    "email": "user@example.com",
    "phone": "+254712345678",
    "status": "active"
  }
}
```

**auth.user.updated**
```json
{
  "event_id": "uuid",
  "event_type": "auth.user.updated",
  "tenant_id": "tenant-uuid",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "user_id": "user-uuid",
    "email": "newemail@example.com",
    "phone": "+254712345679",
    "status": "active"
  }
}
```

**auth.user.deactivated**
```json
{
  "event_id": "uuid",
  "event_type": "auth.user.deactivated",
  "tenant_id": "tenant-uuid",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "user_id": "user-uuid",
    "reason": "account_closed"
  }
}
```

**auth.user.locked**
```json
{
  "event_id": "uuid",
  "event_type": "auth.user.locked",
  "tenant_id": "tenant-uuid",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "user_id": "user-uuid",
    "reason": "too_many_failed_attempts",
    "locked_until": "2024-12-05T11:30:00Z"
  }
}
```

**auth.user.signature_updated** (2026-12-14)

I publish this whenever a person saves, replaces or deletes their saved signature. A service that caches signature images (the shared `auth-client` helper does) drops that user's copy and fetches again from `GET /api/v1/s2s/users/{user_id}/signature` the next time it renders a document. `version` is empty after a delete.
```json
{
  "event_id": "uuid",
  "event_type": "signature_updated",
  "aggregate_type": "auth.user",
  "tenant_id": "primary-tenant-uuid",
  "data": {
    "user_id": "user-uuid",
    "tenant_id": "primary-tenant-uuid",
    "version": "0b6f3c1e-..."
  }
}
```

#### Tenant Events

**auth.tenant.created** / **auth.tenant.updated**

The wire envelope uses `event_type` + `payload` (shared-events convention). Payload fields:

```json
{
  "event_id": "uuid",
  "event_type": "auth.tenant.created",
  "timestamp": "2024-12-05T10:30:00Z",
  "payload": {
    "tenant_id": "tenant-uuid",
    "name": "Tenant Name",
    "slug": "tenant-slug",
    "use_case": "hospitality",
    "created_by": "actor-id",
    "is_demo": false,
    "tax_pin": "P051XXXXXXXX",
    "vat_registered": true,
    "vat_registered_on": "2024-01-01T00:00:00Z",
    "country": "KE"
  }
}
```

`is_demo` (bool) lets downstream consumers (treasury) exclude demo/sandbox tenants from platform revenue. Same payload shape is emitted for `auth.tenant.updated`.

**auth.tenant.synced**
```json
{
  "event_id": "uuid",
  "event_type": "auth.tenant.synced",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "tenant_id": "tenant-uuid",
    "tenant_slug": "tenant-slug",
    "name": "Updated Tenant Name",
    "metadata": {
      "plan": "professional",
      "features": ["mfa", "sso"]
    }
  }
}
```

#### Outlet Events

**auth.outlet.created**
```json
{
  "event_id": "uuid",
  "event_type": "auth.outlet.created",
  "tenant_id": "tenant-uuid",
  "timestamp": "2024-12-05T10:30:00Z",
  "data": {
    "outlet_id": "outlet-uuid",
    "tenant_id": "tenant-uuid",
    "code": "OUTLET-001",
    "name": "Main Outlet",
    "address": {...},
    "brand": {
      "name": "The Nook",
      "logo_url": "https://...",
      "colors": {"primary": "#0f766e", "secondary": "#f36a0c"},
      "contact_phone": "+2547...",
      "sender": "own"
    }
  }
}
```

`auth.outlet.created`, `auth.outlet.updated` and the republished events carry `brand`, the outlet's
effective brand (see "Outlet brand and sender" below). A service caches it the way it caches the
tenant brand.

### Event Publishing

**Transport**: core NATS, written first to the transactional outbox and published by the shared-events outbox poller through its core NATS adapter. There is no `auth.>` JetStream stream, so a consumer that is down when an event is published misses it.

**Subject Pattern**: `auth.{entity}.{action}`

**Reliability**:
- Events are committed with the change that caused them (outbox) and retried until published
- Consumers deduplicate on the event `id`

---

## Integration Security

### Authentication

**JWT Tokens**:
- Signed with RSA-256
- Access tokens: 8 hours by default (`AUTH_TOKEN_ACCESS_TTL`)
- Refresh tokens: 24 hours since last use for staff apps (`AUTH_TOKEN_REFRESH_TTL`), 7 days for rider and customer-facing apps (`AUTH_TOKEN_LONG_REFRESH_TTL`); every refresh extends them
- Token rotation on refresh

**API Keys**:
- Service-to-service communication
- Stored in K8s secrets
- Rotated quarterly

### Authorization

**Scopes**:
- `openid` - Basic OpenID Connect
- `profile` - User profile access
- `email` - Email address access
- `offline_access` - Refresh token issuance
- Service-specific scopes (e.g., `cafe:orders`, `logistics:dispatch`)

**Claims**:
- `sub` - User ID
- `email` - User email
- `tenant_id` - Tenant ID
- `tenant_slug` - Tenant slug
- `roles` - Global roles
- `scopes` - Granted scopes

### Secrets Management

**Two-Tier Configuration**:

**Tier 1 (Developer/Superuser Only)**:
- OAuth client secrets
- API keys
- Encryption keys
- Database credentials

**Tier 2 (Business Users)**:
- Tenant branding
- Feature toggles
- Notification preferences

**Encryption**:
- Secrets encrypted at rest (AES-256-GCM)
- Decrypted only when used
- Key rotation every 90 days

### Webhook Security

**Signature Verification**:
- HMAC-SHA256 signatures
- Secret shared via K8s secret
- Timestamp validation (5-minute window)
- Nonce validation (prevent replay attacks)

---

## Error Handling & Resilience

### Retry Policies

**Exponential Backoff**:
- Initial delay: 1 second
- Max delay: 30 seconds
- Max retries: 3

**Circuit Breaker**:
- Opens after 5 consecutive failures
- Half-open after 60 seconds
- Closes on successful request

### Fallback Strategies

**Auth-Service Unavailable**:
- Return 503 Service Unavailable
- Log error for monitoring
- Alert operations team

**Token Validation Failure**:
- Return 401 Unauthorized
- Clear client-side tokens
- Redirect to login

**Event Delivery Failure**:
- Retry with exponential backoff
- Dead letter queue after max retries
- Manual reconciliation interface

### Monitoring

**Metrics**:
- Authentication success/failure rates
- Token validation latency
- Event publishing success rates
- Webhook delivery success rates

**Alerts**:
- High authentication failure rate
- Token validation errors
- Event delivery failures
- Service unavailability

---

## References

- [OAuth 2.0 Specification](https://oauth.net/2/)
- [OpenID Connect Specification](https://openid.net/connect/)
- [JWT Specification](https://jwt.io/)
- [NATS JetStream Documentation](https://docs.nats.io/nats-concepts/jetstream)


