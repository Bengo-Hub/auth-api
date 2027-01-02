# Auth Service – Developer API Guide

This document explains how to integrate with the Codevertex Auth Service for SSO, OAuth2/OIDC, session management, and admin operations.

## Base URL

Production: `https://sso.codevertexafrica.com`
Local: `http://localhost:4101` (configurable via `AUTH_HTTP_PORT`)

## Authentication Flows

### 1) Local Email/Password

- Register: `POST /api/v1/auth/register`
- Login: `POST /api/v1/auth/login`
- Refresh: `POST /api/v1/auth/refresh`
- Me: `GET /api/v1/auth/me` (requires `Authorization: Bearer <access_token>`)
- Logout: `POST /api/v1/auth/logout` (invalidates JTI and marks session revoked)
- Return after a sign-out: the browser may be sent back to the host of any app registered for
  sign-in (from its redirect addresses, read again every five minutes), to a company's own active
  domain and to the hosts in `AUTH_SECURITY_LOGOUT_REDIRECT_HOSTS`. Any other address ends on the
  sign-in site.

Tokens:
- Access token: JWT (RS256, has `kid`, `sub`, `sid`, `scope`, `email`, subscription claims)
- Refresh token: Opaque string; rotated by default

### 2) OIDC – Authorization Code + PKCE

Discovery:
- `GET /api/v1/.well-known/openid-configuration`
- `GET /api/v1/.well-known/jwks.json`

Endpoints:
- `GET /api/v1/authorize` (requires app session, attaches PKCE `code_challenge`)
- `POST /api/v1/token` (exchanges code for `access_token` and `id_token`)
- `GET /api/v1/userinfo` (returns standard OIDC claims for current user)

Claims highlights:
- `sub` (UUID), `email`, `email_verified`, `tenant_id` (if present), `sid`
- `sub_plan`, `sub_status`, `sub_features`, `sub_limits`, `sub_expires` (subscription enrichment)
- `outlet_id`, `outlet_code`, `outlet_use_case`, `is_hq_user` (outlet context, post-selection)

### 3) Social OAuth (Google, GitHub, Microsoft)

- Google: `POST /api/v1/auth/oauth/google/start` → `GET /api/v1/auth/oauth/google/callback`
- GitHub: `POST /api/v1/auth/oauth/github/start` → `GET /api/v1/auth/oauth/github/callback`
- Microsoft: `POST /api/v1/auth/oauth/microsoft/start` → `GET /api/v1/auth/oauth/microsoft/callback`

When enabled, the service links/creates users by provider subject and email, assigns tenant membership, and issues a first-party token pair.

## MFA – TOTP

- Start TOTP: `POST /api/v1/auth/mfa/totp/start` returns `secret` and the provisioning URL. When an
  authenticator is already enabled, send `{ "current_code": "123456" }` from it: without it the answer
  is 409 `authenticator_exists`, with a wrong one 401 `invalid_totp`. An enrolment-only session can
  never replace an enabled authenticator (always 409).
- Confirm: `POST /api/v1/auth/mfa/totp/confirm` `{ "code": "123456" }`. On success the account's
  other enrolment-only sessions are revoked.
- Regenerate backup codes: `POST /api/v1/auth/mfa/backup-codes/regenerate`. An enrolment-only
  session gets the first set only: when unused codes exist it answers 409 `backup_codes_exist`.
- Consume backup code: `POST /api/v1/auth/mfa/backup-codes/consume` `{ "code": "..." }`
- Wrong authenticator codes on `POST /auth/login` are counted per account: after 5 in 10 minutes the
  answer is 429 `too_many_attempts` until the window passes (Redis; without it the per-address
  limiter remains).
- Lost authenticator: a platform owner calls `POST /api/v1/admin/users/{user_id}/mfa-reset` after
  confirming who is asking outside the system. It removes the authenticator and backup codes and
  revokes every session, is audited as `auth.mfa.reset`, and answers
  `{id, had_authenticator, sessions_revoked}`. A covered account then enrols again at its next sign-in.

## Sign-in methods (`amr`) and the MFA policy

### The `amr` claim

Every access token carries `amr`, the list of methods the session was signed in with (values
from RFC 8176, plus `totp` and `mfa`):

| Value  | Meaning |
|--------|---------|
| `pwd`  | Email and password |
| `otp`  | A one-time code sent to a phone or an email address |
| `fed`  | A social provider (Google, GitHub, Microsoft) |
| `hwk`  | A passkey |
| `pin`  | A service PIN (reserved: PIN sign-in happens in the services that own it, not here) |
| `totp` | An authenticator app code |
| `mfa`  | A second factor was verified on this sign-in |

Examples: `["pwd"]`, `["pwd","totp","mfa"]`, `["fed","totp","mfa"]`, `["otp","totp","mfa"]`,
`["hwk","totp","mfa"]`. The list is stored on the session: `POST /api/v1/auth/refresh`, the OIDC
code exchange (`POST /api/v1/token`, which copies it from the single sign-on session through the
authorization code) and outlet selection repeat it and never add a factor. The ID token carries
the same `amr`. A session signed in before this claim existed has no `amr`.

A resource server that needs a second factor checks that `amr` contains `mfa`. A token without
`amr` is treated as not having it.

### Enrolment-only tokens

When the MFA policy covers a member who has no authenticator app yet, sign-in succeeds with an
enrolment-only session instead of a normal one:

- the token has `mfa_enrollment_required: true`, an `amr` without `mfa`, and `aud` is only
  `mfa-enrollment` (a service validating `aud` refuses it outright);
- it has no `roles`, `permissions`, `user_services`, `outlet_ids`, subscription claims or
  `is_platform_owner`;
- the sign-in response (`/auth/login`, `/auth/phone/otp/verify`, `/auth/webauthn/authenticate/finish`)
  and `GET /auth/me` carry `mfa_enrollment_required: true` and empty `roles` and `permissions`;
- auth-api accepts it only on `GET /auth/me`, `POST /auth/mfa/totp/start`,
  `POST /auth/mfa/totp/confirm`, `POST /auth/mfa/backup-codes/regenerate` and `POST /auth/logout`.
  Any other route answers 403 `mfa_enrollment_required`, and `GET /authorize` treats the caller as
  signed out.

After setting up the authenticator the person signs out and signs in again, now with the code,
and gets a normal token with `mfa` in `amr`. Refreshing an enrolment-only session keeps it
enrolment-only.

`GET /authorize` applies the policy of the tenant the app asks for (or the person's primary
tenant), checking every membership. A session without `mfa` that the policy covers goes back to
the accounts sign-in page with `reason=mfa_required` when the account has an authenticator (sign
in again with the code) and `reason=mfa_setup` when it has none (auth-ui opens the authenticator
setup at once for a signed-in person). A social sign-in with no tenant named lands in the
fallback tenant (`codevertex-demo`), whose sessions are never covered, so before 2026-11-30 a
covered person without an authenticator who signed in to MarketFlow with TikTok or Google was told
to "sign in again" for a code they did not have, and looped.

### Who is covered

The policy is `{"required_roles": [...], "all_accounts": bool}`. A member is covered when any of
their memberships is covered by that tenant's effective policy (one of `required_roles` held there,
or `all_accounts` on), when the policy of the tenant they sign in to has `all_accounts` on, or when a
platform admin turned on enforcement for their account
(`POST /api/v1/admin/users/{id}/mfa-enforcement`; this applies in every tenant). Every membership
counts, not only the tenant named at sign-in, so naming a tenant with a weaker policy never lowers
what an account must prove: a platform owner may sign in to any tenant, and a passkey sign-in names
any tenant. The effective policy is the tenant's own (`mfa_policy` in its metadata) when it has one,
otherwise the platform default (`mfa_policy_default` in the platform tenant's metadata, cached for
30 seconds per pod). With neither, nothing is required. The Hadia tenant seed sets
`required_roles` to `hadia_admin`, `hadia_finance` and `hadia_support`. Shared demo logins are never
covered, because authenticator setup is refused for them: the demo tenant is recognised by its
`is_demo` column and slug only (tenant metadata `is_demo` is platform-only and exempts nothing), and a
demo account by profile `is_demo`, which registration strips and only a platform admin sets.

Every sign-in path applies it:

| Path | Covered, authenticator set up | Covered, no authenticator |
|------|-------------------------------|---------------------------|
| Password (`/auth/login`) | `mfa_required` with `mfa_challenge` and `mfa_methods`; finish on the second step below (older clients may resubmit with `totp_code`) | Enrolment-only session |
| Phone code (`/auth/phone/otp/verify`) | Full session: the phone code is the second factor (`amr` `otp`, `mfa`) | Full session, same |
| Phone and authenticator (`/auth/phone/totp/verify`) | Full session (`amr` `totp`, `mfa`), for when the WhatsApp code did not arrive | Same generic refusal as a wrong code |
| Social provider callback | Redirect to `/auth/mfa?challenge=...` | Enrolment-only session |
| Passkey (`/auth/webauthn/authenticate/finish`) | `{"mfa_required":true,"mfa_challenge":...}` | Enrolment-only session |
| OIDC (`/authorize`, `/token`) | Session without `mfa`: sent back to sign-in (`reason=mfa_required`); `prompt=none` gets `interaction_required`; the code exchange answers `invalid_grant` | Sent back to sign-in; the code exchange issues an enrolment-only token |
| Refresh | Session without `mfa`: 401 `mfa_required` (sign in again) | Session becomes enrolment-only |
| Outlet selection (`/auth/select-outlet`) | Session without `mfa`: 401 | 401 |

Outlet selection mints only for a live session (active, not expired, the same user), so a token
from a logged-out or revoked session cannot renew itself. On a refresh a lookup error answers 5xx
(retry) instead of `mfa_required`, so a brief database error signs nobody out; the sign-in paths
keep failing closed.

Lookup errors fail closed: the code is asked for and a full session is never issued on an error.
An account with an authenticator is still asked for its second factor on password and social
sign-in even when no policy covers it. A phone code sign-in is the exception: proving the phone is
the second factor, so the authenticator is skipped (owner decision, 2026-12-03).

### The second step (default method and alternatives)

Since 3 December 2026 one second-factor engine serves password, social and passkey sign-in. An
account has up to three methods: the authenticator app (`totp`), a code to its verified recovery
email (`email`) and a WhatsApp code to its verified recovery phone (`phone`). It picks one as its
default; with none picked the default is the authenticator, then the phone, then the email. The
second step is owed when the account has an authenticator, or when it picked `email` or `phone` as
its default (and that contact is verified).

A WhatsApp code needs the organisation's own WhatsApp number and credits. Without them the same code
goes to the account's verified email, so tell people to check their email when nothing arrives on
WhatsApp. The API never says which channel carried it.

A pending challenge also offers `backup_code` (listed last, never a default) while the account has
an authenticator and unused backup codes, so a lost phone is not a lockout. A backup code works
once; the verify call takes it as `{challenge, method: "backup_code", code}` and the session `amr`
records it as `otp`. The accounts app sends every password sign-in that owes the second step to
this shared step, so the alternatives always show.

| Call | Body | Answer |
|------|------|--------|
| `POST /api/v1/auth/oauth/mfa/methods` | `{challenge}` | `{default_method, methods: [{method, destination}], code_ttl}`, destinations masked |
| `POST /api/v1/auth/oauth/mfa/send` | `{challenge, method}` (`email` or `phone`) | `{sent, expires_in}`; also the resend |
| `POST /api/v1/auth/oauth/mfa/verify` | `{challenge, method, code}` (`method` defaults to `totp`; `totp_code` still accepted) | Sets the session cookie, `{return_to}` |

The first method that passes ends the step: the challenge is then used, and any other method's code
dies with it. A challenge lives 5 minutes and allows 5 attempts across all methods; each code
allows 5 guesses; an account gets 5 codes per 10 minutes, a resend included. The session `amr` is
the first factor, the method's value (`totp`, or `otp` for an email or WhatsApp code) and `mfa`,
for example `["pwd","otp","mfa"]`.

### Recovery and security settings

A recovery contact never signs anyone in on its own. It resets a forgotten password, or stands in
for a lost authenticator on the second step.

| Call | Body | Answer |
|------|------|--------|
| `POST /api/v1/auth/recovery/start` | `{identifier, channel?}` (sign-in email or verified phone) | Always `{sent: true, expires_in}`; a code goes to the recovery phone or email when the account has one |
| `POST /api/v1/auth/recovery/verify` | `{identifier, code}` | `{reset_token}` for `POST /auth/password-reset/confirm` |
| `POST /api/v1/auth/recovery/verify` | `{challenge, method, code}` | Same as `/auth/oauth/mfa/verify` |
| `GET /api/v1/auth/me/security` | | Default method, methods, recovery contacts, `proof_methods` |
| `POST /api/v1/auth/me/security/proof/send-code` | `{method}` (`email` or `phone`) | A code to a current contact, to prove a change |
| `POST /api/v1/auth/me/security/contact/send-code` | `{kind, value}` | A code to the new recovery email or phone |
| `POST /api/v1/auth/me/security/recovery-email` | `{email, code, proof: {method, code}}` | The new settings; an empty `email` removes it |
| `POST /api/v1/auth/me/security/recovery-phone` | `{phone, code, proof: {method, code}}` | Same for the phone |
| `POST /api/v1/auth/me/security/default-method` | `{method, proof: {method, code}}` | The method must be set up |

A change needs the code sent to the new contact plus a fresh proof of one current factor
(`password`, `totp`, or a code to a current `email` or `phone`). Wrong proofs are capped at 5 per 10
minutes per account. After a change auth-api publishes `auth.user.security_changed` with the old
contacts in `notify_emails` and `notify_phones`. The preferences live in the user's profile
(`mfa_default_method`, `recovery_email`, `recovery_phone`, each contact with its `*_verified_at`);
registration and profile edits cannot set them. In a phone self-signup tenant (Hadia) a phone
sign-in makes the phone the recovery phone, and the default method when none is set and the account
has no authenticator; older accounts get this on their next phone sign-in.

### Editing the policy (platform owners only)

Only a platform owner's session may read or change a policy; a tenant's own admin and
admin-scoped service tokens get 403. Every change is written to the audit log as
`auth.mfa_policy.updated`. The generic tenant update (`PUT /admin/tenants/{id}`) never writes
these keys, a tenant admin cannot set `is_platform_owner`, `billing_mode` or `is_demo` through it,
and its answer to a tenant admin leaves the policy out. It also refuses with 409 `tenant_changed`
when the row changed since it was read, and the policy routes re-apply their change to the newer
row, so neither save can silently revert the other.

```
GET   /api/v1/admin/mfa-policy                       # platform default
PATCH /api/v1/admin/mfa-policy                       { "required_roles": ["..."], "all_accounts": false }
GET   /api/v1/admin/tenants/{tenant_id}/mfa-policy   # the tenant's policy, or inherited
PATCH /api/v1/admin/tenants/{tenant_id}/mfa-policy   { "required_roles": ["hadia_admin"], "all_accounts": false }
PATCH /api/v1/admin/tenants/{tenant_id}/mfa-policy   { "inherit": true }   # follow the platform default again
```

Each answers `{policy, inherited, effective, available_roles}`: the stored policy, whether the
tenant follows the platform default, the policy sign-ins follow, and the role codes to pick from
(the role catalogue, roles the tenant's members hold, and any already in the policy). A role code
is 1 to 64 letters, digits or `_ . : -`, at most 100 per policy. A new policy applies at the next
sign-in or refresh.

## User Profile & Preferences

Update own name, avatar URL, and notification preferences (authenticated):

```
PATCH /api/v1/auth/me
Authorization: Bearer <access_token>
{
  "name": "John Doe",
  "profile_picture_url": "https://cdn.example.com/avatar.jpg",
  "preferences": {
    "language": "English (US)",
    "timezone": "Africa/Nairobi",
    "country": "Kenya",
    "email_alerts": true,
    "push_notifications": false
  }
}
```

### Saved signature (2026-12-14)

Every person has one saved signature, and I keep it here in auth-api so the same signature follows them into every Codevertex service (approvals, receipts, invoices and any other document that names them). The image lives only in private object storage under `auth/users/<user_id>/signatures/`. The user's `profile.signature` holds the reference (`ref`, `sha256`, `version`, `updated_at`), and no service keeps its own copy in a database.

| Endpoint | Body | Answer |
| --- | --- | --- |
| `GET /api/v1/auth/me/signature` | | `{exists, version, updated_at}` |
| `GET /api/v1/auth/me/signature/image` | | The PNG, `Cache-Control: private, max-age=300`, `ETag` is the version; `If-None-Match` with the current version answers 304 |
| `PUT /api/v1/auth/me/signature` | multipart `signature_image`, or JSON `{"signature_data_url": "data:image/png;base64,..."}` | `{exists, version, updated_at}` |
| `DELETE /api/v1/auth/me/signature` | | 204; the image and the profile entry are removed for good |

The upload must be a PNG of at most 1 MB. I check the type from the bytes, run it through the shared upload rules (malware scan, re-encode, longest side 1200 px) and always store a PNG, because the PDF renderers in our services read PNG. Every save is stored under a new key, so the version changes and any cache keyed by version picks up the new image by itself; the previous image is deleted once the profile points at the new one.

Each save and each delete publishes `auth.user.signature_updated` with `{user_id, tenant_id, version}` (the user's primary tenant, and an empty version after a delete). A service that caches signatures drops its copy for that user when this event arrives.

For a service printing someone's signature on a document:

```
GET /api/v1/s2s/users/{user_id}/signature?tenant_id=<tenant uuid>
X-API-Key: <internal service key or a registered app key>
{"exists": true, "version": "...", "updated_at": "2026-12-14T09:00:00Z", "url": "<signed link, valid 10 minutes>"}
```

`tenant_id` is optional; when given, a user who is not a member of that tenant answers 404, so a service can keep to the tenant it renders for. A user without a signature answers `{"exists": false, "url": ""}`. Go services use the shared `auth-client` helper, which caches the image by version, retries a few times with backoff and never blocks a document: no signature means a blank signature line.

A service whose sign-in holds no auth-api token when the user signs (TruLoad after the SSO exchange) saves or removes the signature on the user's behalf with the same key: `PUT /api/v1/s2s/users/{user_id}/signature` takes the same body as `PUT /me/signature`, and `DELETE` removes it. Both publish `auth.user.signature_updated`.

## Authenticated Password Change

For logged-in users who know their current password (no reset token needed):

```
POST /api/v1/auth/me/change-password
Authorization: Bearer <access_token>
{ "current_password": "OldPass!", "new_password": "NewStr0ng!" }
```

Returns `{"status":"password_changed"}` on success. Use `POST /api/v1/auth/password-reset/request` + `POST /api/v1/auth/password-reset/confirm` for the forgotten-password email flow.

## Session Management

```
GET  /api/v1/auth/sessions               # List current user's sessions
POST /api/v1/auth/sessions/revoke        # Revoke a session: { "session_id": "..." }
POST /api/v1/auth/sessions/revoke-all    # Revoke all except current
```

### Cookie session for browser apps

Added 2026-11-17 for the plan to move login tokens out of browser storage. The refresh token lives in a host-only cookie on the auth host, so page scripts never read it. The access token comes back in the body and the app keeps it in memory. No app uses these routes yet.

```
POST /api/v1/session/start     # body {refresh_token, client_id} from the code exchange; one refresh, then the cookie is set
POST /api/v1/session/refresh   # reads the cookie, rotates it, returns a new access token
POST /api/v1/session/end       # revokes the cookie's session and clears the cookie (200 even with no cookie)
```

- Cookie: `__Host-cv_refresh`, Secure, HttpOnly, Path=/, SameSite=Lax, no Domain. It expires with the refresh token.
- Reply body (start and refresh): `access_token`, `token_type`, `expires_in`, `refresh_expires_in`, `user`, `tenant`, `roles`, `permissions`, `amr`. It never carries `refresh_token` or `session_id`.
- CSRF: every call carries `X-Requested-With: codevertex` and an `Origin` on the CORS allowlist, or it gets 403 before any session is read. The custom header forces a CORS preflight, and SameSite alone is not enough because every `*.codevertexafrica.com` host (webmail included) is the same site.
- Calls use `credentials: 'include'`. The routes share the `/api/v1/auth/refresh` rate limit.
- Rotation and reuse follow `/api/v1/auth/refresh`: an old cookie value replayed within 60s is refused, after that the session is revoked. A failed refresh leaves the cookie alone, because another tab may already have stored the rotated value.
- `/session/end` also blocklists the access token when the call sends that session's token as `Authorization: Bearer`. Otherwise the access token runs out on its own short expiry.
- `/session/start` rotates the posted token, so the copy the page saw at the code exchange stops working.
- Only `*.codevertexafrica.com` apps use this. Cross-site hosts (tenant custom domains) keep their stored tokens, since browsers drop third-party cookies. The `bb_session` SSO cookie is unchanged.
- Sign-ins from the accounts UI (`Origin` equal to `AUTH_UI_URL`) get no `refresh_token` or `session_id` in the body of `/auth/login`, `/auth/register`, `/auth/register/oauth`, `/auth/phone/otp/verify` and `/auth/webauthn/authenticate/finish` (2026-11-18). That page keeps its session in `bb_session` and never read them. Every other origin still gets both, because in-app passkey sign-in hands `refresh_token` to `/session/start` and custom domains, terminals and mobile apps store it. `/auth/refresh` and `/token` are unchanged.

## Admin APIs

Platform-wide admin endpoints require a platform owner session (or an admin-scoped service token):

- Tenants: `GET/POST /api/v1/admin/tenants`, `DELETE /api/v1/admin/tenants/{id}`, `POST .../approve|reject`
- Business invites: `POST /api/v1/admin/business-invites` (signed-in platform owner only)
- OAuth Clients: `GET/POST /api/v1/admin/clients`
- Users: `GET /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}`, `POST /api/v1/admin/users/{id}/suspend|deactivate|activate`
- Roles and permissions: `/api/v1/admin/roles`, `PUT /api/v1/admin/roles/{code}/permissions`, `GET /api/v1/admin/permissions`
- Password policy, platform and tenant MFA policy, MFA reset, apps and keys, backups, integrations
- Sign-in URL repair: `POST /api/v1/admin/tenants/{id}/provision-oauth-redirects` (platform owners only since 2026-12-02)
- Entitlements: `GET/POST /api/v1/admin/entitlements`
- Usage increment: `POST /api/v1/admin/usage/increment`
- Rotate signing keys: `POST /api/v1/admin/keys/rotate`

### Who is a platform owner (2026-12-02)

A platform owner is an active member of the `codevertex` tenant holding a platform owner role. The
roles come from `PLATFORM_OWNER_ROLES` (comma list, default `superuser,superusers`). `admin` is not
one: in `codevertex`, as in every organisation, it is a tenant admin role. Token minting, `/me`, the
login response, OIDC `/authorize` and `/token`, and the services resolver all use the same predicate
(`internal/platformowner`). Access tokens minted before a deploy keep their claim until they expire.

### Tenant team and profile endpoints (permission based)

A member of the target organisation (token `tenant_id` equal to `{id}`) may call these when they hold
a tenant admin role (`admin`, `superuser`, `superusers`) or the permission code. Platform owners and
admin-scoped service tokens may call them for any organisation.

| Endpoint | Permission |
|----------|------------|
| `PUT /api/v1/admin/tenants/{id}` (own profile; `is_demo`, platform-only metadata and the MFA policy stay with platform owners) | `auth.tenants.change` |
| `GET /api/v1/admin/tenants/{id}/members` | `auth.users.view` |
| `POST /api/v1/admin/tenants/{id}/members` | `auth.users.add` |
| `PUT /api/v1/admin/tenants/{id}/members/{user_id}`, `POST .../service-pin` | `auth.users.change` |
| `DELETE /api/v1/admin/tenants/{id}/members/{user_id}` | `auth.users.delete` |
| `POST /api/v1/admin/users/{user_id}/reset-password`, `POST .../send-password-reset` | `auth.users.change` |
| `GET /api/v1/admin/tenants/{id}/assignable-roles` | `auth.users.add` or `auth.users.change` |
| `GET /api/v1/admin/tenants/{id}/permissions` | `auth.users.add` or `auth.users.change` |

### Anti-escalation

Nobody gives a role they could not hold themselves. The rule applies to every signed-in person,
platform owners included; service-to-service calls (no signed-in person) are exempt. For each role a
member does not hold yet (adding or updating a member):

1. A wildcard role (`admin`, `superuser`, `superusers`) needs the caller to hold that role or a
   platform owner role.
2. Any other role's permission codes must all be the caller's. A caller holding a wildcard role
   holds every permission.
3. Outside the platform team, the role must belong to a service in the organisation's plan, or be a
   cross-service job role (scope `platform` or empty) other than the super and platform-only roles
   (`developer`, `member`, `customer`).

A refusal is 403 `role_not_grantable`, naming each role and why. The earlier 422 `role_not_allowed`
(super, platform-only or unknown roles) still comes first. The same rule protects members: changing,
removing, setting a PIN for or resetting the password of a member holding a role the caller could
not give is 403 `member_not_manageable`. `PUT /api/v1/admin/roles/{code}/permissions` refuses codes
the caller does not hold (403 `permission_not_grantable`). Adding a member also checks the plan's
`max_admins` limit (422 `admin_limit_reached`), as updating already did.

`GET /api/v1/admin/tenants/{id}/assignable-roles` answers the roles the caller may give there:
`{"roles":[{"role_code","name","description","scope","is_wildcard","permission_codes"}]}`, sorted by
code. Floor roles are also matched to the organisation's kinds of business (its use cases): a
waiter, bar, kitchen or floor supervisor is offered only to hospitality-type businesses, a
technician only to services businesses, and so on. The map is `usecase.DefaultRoleUseCases`, and
config `ROLE_USE_CASES` (JSON `{"role": ["use_case", ...]}`, codes or aliases) replaces it. An
organisation with no use case, or only use cases the map does not mention, sees every role, so a
missing use case never empties the list. `GET /api/v1/admin/tenants/{id}/permissions` answers the permission catalogue (same shape as
`GET /api/v1/admin/permissions`) limited to the services in the plan plus the tenant `auth.*` codes
(`TENANT_AUTH_PERMISSIONS`; default the profile, preferences, notifications and users codes plus
`auth.tenants.view` and `auth.tenants.change`). The role catalogue behind both is cached for a minute.

Each assignable role also carries `is_customer` (a customer role, see below), and
`?kind=staff|customer|all` filters on it (default `all`). The Team screen asks for `kind=staff`: customer
roles come from the services' own signup flows, never from the Team screen.

When a member is given a service none of their roles belongs to, the update answers 422
`role_required_for_service` with `details.services`, `details.roles_by_service` and
`details.unsynced_services`. `roles_by_service` suggests, per service, only staff roles the caller may
give (the assignable-roles rule; never a customer role). `unsynced_services` names the services whose
catalogue holds no staff role at all: those services have not synced their roles into auth yet.

### Staff, customers and system accounts (2026-12-02)

Every tenant membership has a **kind** (`internal/memberkind`):

| Kind | Rule |
|------|------|
| `system` | The person's account is a system account: User.profile `account_type` is `"system"`. Platform-management accounts (for example the platform admin mailbox) keep their roles and logins but are never employees or staff of any tenant. |
| `customer` | Every role the membership holds is a customer role, or it holds no role at all. |
| `staff` | Anyone else. One staff role among customer roles makes the person staff. |

**Customer roles** come from config `CUSTOMER_ROLES` (comma list). The default is
`customer,member,student,parent,client,isp_customer,library_member,guest,patient`. Role codes match
exactly (case sensitive). The same list decides the member kind, keeps customer roles out of the staff
role pickers and drives the access rules below.

**Account type** is `system` or `person` (the default). Only a platform owner changes it:

```
PATCH /api/v1/admin/users/{user_id}/account-type
{"account_type": "system"}      // or "person"
```

The change is audited (`auth.user.account_type_changed`) and reaches the person's tokens at their next
sign-in or refresh. `PATCH /api/v1/admin/users/{id}` never changes it, whatever its profile body says.

Where it shows:

- Access tokens (REST and OIDC) and the OIDC id token carry the claim `account_type: "system"` for a
  system account. For a person the claim is left out.
- `/api/v1/auth/me` and the login response's user carry `account_type` (`system` or `person`).
- `GET /api/v1/admin/users` and `GET /api/v1/admin/users/{id}` carry `account_type`.
- Member lists carry `kind` and `account_type` on every member, and take `?kind=staff|customer|system|all`
  (default `all`, so existing callers see no change):
  - `GET /api/v1/admin/tenants/{id}/members` (paged);
  - `GET /api/v1/s2s/tenants/{tenant_id}/members` (the same list for services, `X-API-Key`);
  - `GET /api/v1/s2s/{tenant}/users` (the flat list services use for backfills, `X-API-Key`).
  An unknown `kind` is 400.

**Customers keep only their signup service.** A customer membership records the service it signed up
from in its `services` (OIDC self-join, password sign-in through a customer app, registration, social
sign-in, phone signup, or a service adding its own member). The service comes from the OAuth client's
metadata `signup_service`, else config `CLIENT_SIGNUP_SERVICES` (`client=service` entries, default
`ordering-ui=ordering,codevertex-website=digitika,projects-portal=projects,hadia-ui=hadia`). The services
resolver never gives a customer every service: a customer gets the recorded services, else only the
services their roles back by scope or permission, and a role auth does not know gives nothing.
Recorded services are bounded by the plan, except a tenant's own app: config `TENANT_APP_SERVICES`
(default `hadia`) lists services that are one tenant's app rather than a platform service sold in
plans, so Hadia customers keep `hadia` although Hadia runs on a treasury plan. A tenant admin may set
a customer's services by hand (members `PUT`) without a staff role behind them; the plan, or the
tenant-app list, still bounds them.
`POST /api/v1/admin/customer-services/backfill` (platform owners only) records the service on existing
customer memberships with none: from the person's first session in that tenant through a customer app,
else from the tenant's phone signup services. It is a dry run unless `?apply=true`, takes an optional
`?tenant_id=`, only ever touches memberships with no services recorded, and lists the rest for review.

#### Contract for downstream services: who is staff

A service that creates employees, staff records or team rosters from auth members (erp-api's employee
backfill and its `auth.user` consumers, for example) decides "staff" like this:

1. Ask for staff only: `GET /api/v1/s2s/{tenant}/users?kind=staff` (or `?kind=staff` on the members
   list). Customers and system accounts are never returned.
2. When reading a list without the filter, treat a person as staff only when the member's `kind` is
   `staff`. `auth.user.*` events carry `roles` (and `services`) but not `kind`: a consumer creating an
   employee from an event first checks the roles (not staff when every role is a customer role), then
   confirms with the staff list in step 1 (it also leaves out system accounts) before creating anyone.
3. Never create an employee for a token or member whose `account_type` is `system`, whatever its roles.
4. Customer roles are those in `CUSTOMER_ROLES` (default above). Do not keep a second hard-coded list;
   prefer the `kind` field, which already applies auth's list.

### Service role sync and the unused-role clean-up (2026-12-03)

A service pushes its whole role catalogue to `POST /api/v1/s2s/roles/sync` (`X-API-Key:
{INTERNAL_SERVICE_KEY}`), at startup and after its roles change:

```json
{"service": "treasury", "complete": true, "roles": [
  {"role_code": "treasury_accountant", "name": "Books accountant", "description": "...",
   "scope": "treasury", "permissions": ["treasury.ledger.view"], "customer": false}]}
```

- Use a service-prefixed code whenever the local code is generic (`viewer`, `member`, `accountant`,
  `cashier`, `admin`): auth role codes are global across services. Map the code back to the local
  role in the service's SSO role mapper.
- `permissions` and `customer` are recorded, never linked: a push does not change the JWT.
- A core role (`CORE_ROLES`, default superuser, superusers, admin, manager, staff, member, customer,
  developer, viewer, client, guest) and a role another scope owns are kept as they are and returned
  in `conflicts`.
- Retry with exponential backoff and jitter, a timeout per call and a bounded number of attempts;
  never block startup. The Go services share `internal/rolesync` (identical copies).

Platform owners only (a platform owner's session; an admin-scoped service token is refused):

| Method | Path | What it does |
|---|---|---|
| GET | `/api/v1/admin/roles/unused` | Dry run: `unused`, `seed_only` and `pending_service_sync` roles with their permission codes, each service's last push (`services`), `customer_mismatches` and `protected_roles`. Changes nothing. |
| POST | `/api/v1/admin/roles/unused/delete` | Body `{"role_codes": ["..."]}` (at most 200). Deletes the roles and their `RolePermission` rows in one transaction, only when every code is in `unused` at that moment. Otherwise 409 `roles_not_deletable` with `details.refused[]` (`role_code`, `reason`: `protected`, `held`, `declared_by_service`, `declared_by_auth_seed`, `service_never_synced`, `not_found`, `not_unused`, `invalid_code`, `duplicate_code`) and nothing is deleted. Audited per role as `auth.role.deleted_unused`. |

## App Management (S2S Tokens)

Platform admins manage GitHub-style `bng_app_*` tokens for service-to-service authentication:

```
POST   /api/v1/admin/apps              # Create app, returns one-time bng_app_* token
GET    /api/v1/admin/apps              # List apps (token never shown again)
GET    /api/v1/admin/apps/{id}         # Get app metadata
PUT    /api/v1/admin/apps/{id}         # Update name/description/scopes
DELETE /api/v1/admin/apps/{id}         # Delete app
POST   /api/v1/admin/apps/{id}/rotate  # Rotate token (returns new one-time token)
POST   /api/v1/admin/apps/{id}/revoke  # Revoke without delete
GET    /api/v1/admin/api-keys/validate # Validate bng_app_* or bng_* tokens (public, no auth)
```

Services pass the app token as `X-API-Key: bng_app_<token>` on inter-service requests.

## API Key Management (Tenant/Developer Keys)

```
POST   /api/v1/admin/api-keys          # Create API key
GET    /api/v1/admin/api-keys          # List API keys
DELETE /api/v1/admin/api-keys/{id}     # Revoke API key
GET    /api/v1/admin/api-keys/validate # Validate key (also handles bng_app_* prefix)
```

## Integrations

```
POST /api/v1/admin/integrations        # Create integration config (encrypted)
GET  /api/v1/admin/integrations        # List integrations
GET  /api/v1/admin/integrations/{id}   # Get integration
PUT  /api/v1/admin/integrations/{id}/status  # Enable/disable integration
DELETE /api/v1/admin/integrations/{id} # Delete integration
GET  /api/v1/auth/integrations/active  # Public: list enabled integrations for login UI
```

## Rate Limiting & Metrics

- Redis-backed fixed window on login/refresh (configurable in code).
- Prometheus metrics: `GET /metrics`.

## Error Contract

```json
{ "error": "message", "code": "identifier", "details": {} }
```

## Security Notes

- JWTs are RS256-signed; verify via JWKS and `kid`.
- Keep refresh tokens secret; they are rotated by default.
- Use HTTPS in production everywhere; rotate keys regularly (`/keys/rotate`).
- App tokens (`bng_app_*`) shown exactly once at creation and rotation — store them immediately.

## Example – Authorization Code + PKCE

1) Generate verifier/challenge using S256
2) Call `/authorize?client_id=...&redirect_uri=...&response_type=code&scope=openid%20email&code_challenge=...&code_challenge_method=S256&state=...&nonce=...`
3) On redirect, exchange code at `/token` with `code_verifier`
4) Use `access_token` for API calls; parse `id_token` for identity claims.

## Example – Service-to-Service (App Token)

```bash
# Validate an app token (used by downstream services)
curl https://sso.codevertexafrica.com/api/v1/admin/api-keys/validate \
  -H "X-API-Key: bng_app_<token>"
# Response: { "client_id": "app_abc123", "scopes": ["s2s:*"], "roles": ["superuser","service"] }
```

An App can belong to one outlet of its business (App `metadata.outlet_id`, 24 December 2026). Key validation then also returns `"outlet_id"`, and a client_credentials access token carries the `outlet_id` claim. Services treat such a caller as that outlet only: what it creates is stamped with the outlet, and it reads only that outlet's records. The App list and detail responses show `outlet_id` too. Today only a merge sets it: when a business joins another as an outlet, its own Apps move with it and act for that outlet, so its site or panel keeps working on its own records without seeing the rest of the business.
