# Tenant merge: one business becomes an outlet of another

Date: 2026-12-19. Owner: platform owner (Codevertex). Status: approved by the owner 2026-12-19. Taka
confirmed the Nook merge on 2026-12-23 and the owner added outlet-level branding and senders (see
"Update 2026-12-23" at the end); the build is in progress. Step 1 in auth-api (the `tenant_merges`
record, the dry run endpoint, outlet brand and outlet domains) was built on 2026-12-23 per
`docs/superpowers/plans/2026-12-23-tenant-merge-auth.md`. Step 1b (the account move, the services'
results with the step timeout and retry, the start, status and retry endpoints, and `merged_into` on
the public lookups) was built on 2026-12-24 per
`docs/superpowers/plans/2026-12-24-tenant-merge-auth-run.md`. Step 2, subscriptions-api's merge
handler, was built on 2026-12-24 (subscriptions-api a398faf, plan
`docs/superpowers/plans/2026-12-24-tenant-merge-subscriptions.md` there). Step 3, notifications-api's
outlet sender, outlet brand and merge handler, was built on 2026-12-24 (notifications-api e37cc4f, c7fccfd
for opt-outs on single marketing sends, and 30c6a09 for the merge handler; plan `docs/superpowers/plans/2026-12-24-tenant-merge-notifications.md`
there). Step 4, marketflow-api's merge handler, was built on 2026-12-24 (marketflow-api 207c6a2).
treasury, the-nook and the auth-ui wizard follow. The production run waits for the owner's own
go-ahead after the dry run, and the dry run still shows one blocker, The Nook's tax PIN. Paid time
left on S's plan is not refunded (owner, 2026-12-19).

## Intent and why

A business that runs on Codevertex as its own tenant sometimes turns out to belong to another
tenant's owner, and the owner wants it run as one more branch (outlet) of the parent. The first
case is The Nook (tenant `the-nook`), which Taka may fold into Urban Loft (`urban-loft`) as an
outlet. I want a reusable tool so this is never a hand-run database job: the platform owner picks
the business to merge and the parent, sees a dry run, confirms, and every service follows.

Success: after a merge the parent's people sign in once and see the new outlet; the merged
business has no subscription of its own and no duplicate people; billing, credits and agreements
sit on the parent; and, for the services the owner ticks, the merged business's history (sales,
stock, invoices, ledger, customers) shows under the parent, attributed to the new outlet.

## Goals

1. Platform-owner action: merge tenant S (source) into tenant T (target) as a new outlet O of T.
2. Dry run first, showing exactly what will move, what collides and what blocks.
3. Account move, always:
   - O is created under T from S's main outlet (name, use case, address, timezone). S's other
     outlets become further outlets of T.
   - People: each member of S joins T. **A person who is already a member of T is not duplicated:
     their existing T membership gets O (and S's other outlets) added to `outlet_ids`, and keeps
     T's roles** (owner, 2026-12-19). Their S membership is ended.
   - Sign-in apps, OAuth clients and API keys of S are re-pointed to T, so apps built for S (The
     Nook's panel) keep working under T.
   - Billing (subscriptions-api): S's support agreements and credit wallet balances move to T;
     S's subscription is closed with no refund for paid time; T's plan must have room for the
     extra outlet(s), otherwise the merge is blocked with the plan T needs.
4. History move, optional and per service (owner, 2026-12-19: "ensure this is done"): for each
   service the owner ticks, that service re-keys S's rows to T and stamps them with O. Services in
   scope: pos, inventory, treasury, ordering, logistics, marketflow, notifications, erp, projects.
5. S is never deleted: it is marked `merged` with `merged_into = T` and `merged_at`, cannot sign in
   or be billed, and auth redirects lookups of S to T.
6. Idempotent and resumable: each step and each service records its state; running the merge
   again finishes what is left and changes nothing already done.
7. Full audit trail: who ran it, the dry-run report, each step's result.

## Non-goals

- Splitting a tenant, or merging two tenants into a brand new third one.
- Merging two tenants that are both in use by different owners without the platform owner.
- Rewriting history numbers (receipt or invoice numbers) to the parent's sequence.
- The unused services (isp-billing, hospital, legal management), per the standing rule.

## Anti-goals (a failure even if it runs)

- A person ends up with two accounts or two memberships in T.
- Money is lost or double counted: a ledger that no longer balances, a credit balance counted on
  both tenants, a paid period billed again.
- A service is left half moved with no visible state, or a retry loop hammers a service (every
  retry is bounded with backoff and ends in a visible failed state).
- A tenant's data becomes visible to another tenant during or after the merge.
- Source data is destroyed before the target holds it.

## Constraints found in the code

- auth-api owns tenants, outlets and memberships. `tenant_memberships` is unique on
  (user_id, tenant_id) and holds `outlet_id` plus `outlet_ids`; outlets are unique on
  (tenant_id, code), so O may need a new code if S's code exists in T.
- Services keep their own copies and key everything on `tenant_id`; cross-service work goes
  through the shared outbox and NATS events (`auth.outlet.*` today) and S2S calls with the
  internal service key. Each service owns its own data (no service writes another's tables).
- Per-tenant unique keys that collide when rows are re-keyed: inventory `items (tenant_id, sku)`,
  treasury `chart_of_accounts (tenant_id, account_code)`, marketflow `contacts (tenant_id,
  email_normalized)` and `(tenant_id, phone_subscriber_digits)`. Other services will have more;
  each service's merge handler lists and resolves its own.
- marketflow is the customer source of truth and a person is linked across tenants, never copied
  (owner, 2026-12-07).
- Retries follow the fast-fallback rule: bounded attempts, exponential backoff with jitter, a
  failed state with a reason and an alert, never an immediate redelivery loop.

## Approaches considered

1. **Orchestrator in auth-api with per-service merge handlers (chosen).** auth-api runs the merge
   as a state machine (`tenant_merges` table): it does the account move itself, then publishes
   `auth.tenant.merge.requested` with (merge id, S, T, O, the outlet map and the ticked services).
   Each service has one consumer that runs its own idempotent `MergeTenant` job and reports back
   on `<service>.tenant.merge.completed` or `.failed`; auth records each result. Fits ownership
   (each service moves only its own rows) and the existing outbox and event pattern; the cost is a
   handler in every service.
2. Central script with database access to every service. Fast to write, but breaks data
   ownership, skips each service's caches and projections, and cannot be resumed safely.
3. Copy-then-archive: services copy S's rows into T as new records and leave S intact. Safe but
   doubles data and breaks references (a sale pointing at a customer id that now has two copies).

## The merge as the owner meets it

In auth-ui (platform owner only), Tenants, a business's menu: "Merge into another business".

1. Pick the parent (T). Tick the services whose history should move (all ticked by default for
   services where S has data; the dry run shows row counts per service).
2. Dry run report:
   - the outlet(s) S becomes in T, with any renamed outlet code;
   - people: who joins T, who is already in T and only gains the outlet;
   - sign-in apps and keys re-pointed;
   - billing: subscription closed, agreements and credit balances moved, T's plan check;
   - per ticked service: rows to move and collisions with how each resolves;
   - people whose role in T is lower than their role in S (flagged, not changed);
   - blockers (KRA PINs differ or missing, T's plan has no room, S already merged, S is T, either
     is a demo tenant).
3. Confirm by typing S's slug. Progress shows per step and per service; a failed service shows its
   reason and a Retry button. The merge is done when every ticked service reports done.

## Collision rules (my calls, see "Theirs" for the ones to confirm)

- Inventory items with the same SKU in S and T: kept as one item when name and unit match (stock
  of S lands at O's warehouse); otherwise S's item gets a suffixed SKU (`<sku>-<S code>`), listed
  in the dry run.
- Treasury: accounts map by account code onto T's chart; an S account with a code T lacks is
  created in T. Balances are not re-posted: S's journal lines move as they are, tagged with O, so
  T's ledger stays balanced because each journal entry moves whole. Open accounting periods of S
  that overlap T's closed periods block the treasury move until the owner reopens or confirms.
- MarketFlow contacts matching on email or phone: merged into T's existing contact (the person
  link), S's activity attached to it; no duplicate contact.
- Receipt, invoice and document numbers keep their original values and get O's outlet tag; new
  documents at O use T's sequences from then on.

## Services and what each handler moves

| Service | Moves (re-key S to T, stamp O) |
|---|---|
| auth | outlets, memberships (dedupe), apps, OAuth clients, API keys; S marked merged |
| subscriptions | support agreements, credit wallets and ledgers; S subscription closed; usage history kept on S |
| notifications | templates, sender settings, delivery history; credit balance is in subscriptions |
| marketflow | contacts (dedupe), leads, campaigns, activity |
| treasury | chart (mapped), journals, invoices, payments, wallets, payment channels, users |
| pos | sales, shifts, staff (dedupe on auth user), outlet settings |
| inventory | items (SKU rule), stock, warehouses as O's, suppliers (dedupe on name and phone) |
| ordering, logistics | catalogs, orders, riders, outlets as O |
| erp, projects | employees (dedupe on auth user), payroll history, projects |

A service with no rows for S reports done immediately.

## Left to the builder

Event payload shape, table and column names, the per-service batch size, how auth redirects
lookups of S, the exact retry budget per service, and how each UI caches tenant data after a
merge.

## Calls made after the builder check (mine, the owner can change them)

- History move: no service is ticked by default; the dry run shows row counts and the owner ticks
  the ones to move ("only if you ask for it").
- Customers in pos, treasury and ordering already key on marketflow contacts (`crm_contact_id`):
  marketflow merges contacts first by email or phone, and each service repoints `crm_contact_id`
  to the surviving contact, so the "no duplicate people" rule holds for customers too.
- Tokens and offline devices still carrying S: auth stops issuing tokens for S; every service's
  cached tenant status shows S as merged and refuses writes with "this business was merged into
  T, sign in again". Nothing is silently re-keyed.
- Billing: creating O goes through the normal outlet path, which checks limits only (the
  `outlet_created` consumer provisions plan families and charges nothing). No room on T's plan
  blocks the merge and names the plan T needs; it never upgrades or charges by itself.
- Blockers: S or T is a demo tenant (`is_demo`), S already merged, S equals T. An exempt T
  (`subscription_exempt`) is allowed; S's agreements still move to it.

## Owner decisions (2026-12-19)

1. **Tax identity:** the merge is blocked when S and T have different KRA PINs ("block the merge
   if the pins differ"). Only one legal entity's businesses are merged, so moving treasury and pos
   history never mixes two taxpayers' records. When either tenant has no PIN on file, the dry run
   shows a blocker asking for it to be set first. The PIN is read from where treasury keeps the
   tenant's KRA settings (eTIMS configuration); the builder confirms the field.
2. **Roles:** a person in both tenants keeps T's roles. The dry run lists everyone whose role in T
   is lower than their role in S, so the owner or T's admin can raise it by hand. No per-outlet
   roles are added.
3. **Failure:** fix forward. The account move stays done; a service whose history move fails for
   good shows its reason and a Retry button, and its unmoved rows stay untouched on S until a retry
   succeeds. There is no undo.

## Update 2026-12-23: merge confirmed, outlet brand and sender added

### What the owner said (relayed by the broadcast session, 2026-12-23)

Taka stays owner of both businesses. `the-nook` becomes an outlet of `urban-loft` and shares
urban-loft's subscription (CRM, treasury, notification and AI credits). The Nook outlet keeps its
own WhatsApp number, email sender settings and so on, so it never sends as Urban Loft. Core
services (auth, notifications, subscriptions and the rest) support outlet-level branding: an
outlet's own brand colours, logo, domains and subdomains, because one business can own
sub-businesses in the same or a different sector.

### What production holds (read-only checks, 2026-12-23)

| | the-nook (S) | urban-loft (T) |
|---|---|---|
| Plan | TREASURY_LITE, trial until 2027-01-19, nothing paid | POWERSUITE_HOSP_PRO, active monthly, renews 2027-01-03 |
| Products | auth, marketflow, notifications, subscription, treasury | the same plus pos, inventory, ordering, logistics, whatsapp_messaging |
| Outlets | MAIN "Main / HQ" (hospitality, HQ) | BUSIA "Urban Loft Cafe Busia" (hospitality, HQ); plan allows 5 |
| Tax PIN in auth | none | on file |
| eTIMS device in treasury | none | none |
| Brand in auth | no logo, no colours | logo and colours (primary, secondary, accent) |
| Taka's role | superuser | admin |
| Anthony (GM) | admin | admin |
| MarketFlow WhatsApp number | its own (ends 156) | its own (ends 623) |
| auth contact_phone column | empty (only metadata.contact_phone set) | |

Since auth-api 9c8383c a tenant superuser who is not a platform owner counts as the business owner
for broadcasts and the billing contact.

### Blockers the dry run shows today

1. **Tax PIN.** S has no PIN on file and the 2026-12-19 rule blocks a merge when either tenant has
   none or the two differ. If The Nook trades under the same PIN as Urban Loft, setting that PIN on
   the-nook clears it; if it is a different taxpayer, the rule blocks the merge and only the owner
   can change the rule. This is the owner's call before the production run.
2. **Role.** Taka is superuser in S and admin in T. Decision 2 keeps T's role, so the dry run flags
   her; raising her to superuser in T keeps her the business owner for broadcasts and billing.

### Goal 8: outlet brand and outlet sender

An outlet may carry its own brand and its own sender. Anything an outlet does not set is inherited
from its tenant at read time, never copied, so a tenant brand change reaches every outlet that has
not customised it.

- **Brand (auth-api owns it).** Kept in the outlet's `metadata.brand`: `name` (the trading name
  shown to customers), `logo_url`, `colors` (the tenant's `brand_colors` shape: primary, secondary,
  accent), `website`, `contact_email`, `contact_phone`. One resolver returns the effective brand for
  (tenant, outlet). `auth.outlet.created` and `auth.outlet.updated` carry it, so services cache it
  the way they cache the tenant brand.
- **Sender policy.** `metadata.brand.sender` is `inherit` (default: a branch sends as its tenant)
  or `own` (a sub-business: it sends only from its own number and address). An `own` outlet with no
  sender of its own gets "not configured", the same rule WhatsApp already follows for tenants, so it
  can never fall back to the parent's number or address.
- **Domains and subdomains.** `tenant_domains` gains a nullable `outlet_id`. A hostname then resolves
  to (tenant, outlet), and the public tenant lookup returns the outlet's effective brand with it.
  The Nook's own domain stays The Nook's.
- **notifications-api.** `provider_settings` gains a nullable `outlet_id`. Lookups go outlet, then
  tenant, then platform; an `own` outlet stops at the outlet for WhatsApp and email. Message requests
  and party notices carry an optional `outlet_id`; the email layout takes the outlet's logo, colours
  and name. The merge handler moves S's templates and sender settings to T with `outlet_id` set to O,
  so The Nook keeps its WhatsApp number and email sender.
- **subscriptions-api.** One subscription on T. Credits (CRM, treasury, notifications, AI) are one
  pool on T, and each usage row records the outlet, so T sees what each outlet used. Email domains
  (`tenant_email_domains`) gain the outlet they belong to.
- **marketflow-api.** The tenant's WhatsApp number becomes per outlet for an `own` outlet (the chat
  widget, inbox and follow-ups use the outlet's number). Contacts merge by the existing person rules
  and keep an outlet tag; a Business Profile location belongs to one outlet.
- **Apps built for S (The Nook panel).** The merge re-points S's SSO client and API keys to T. The
  Nook app then runs with `CODEVERTEX_TENANT=urban-loft` and a new `CODEVERTEX_OUTLET` (O's code),
  and sends the outlet on every call to treasury, marketflow, notifications and subscriptions.

### Scope of the first merge

S subscribes to auth, marketflow, notifications, subscription and treasury only. The orchestrator
waits only for the services S is subscribed to; the dry run lists every other service as "nothing
to move" and they report done at once. The Nook's own app keeps its bookings, guests and books in
its own database; only its platform records move.

### Build order

1. auth-api: `tenant_merges` state machine and the read-only dry run; outlet brand in
   `metadata.brand`, its resolver and events; `outlet_id` on domains. **Built 2026-12-23 and
   2026-12-24** (with the account move, the endpoints and the service results).
2. subscriptions-api: merge handler (agreements and credits to T, S's trial closed), outlet on
   usage rows and email domains. **Merge handler built 2026-12-24**; email domains carry the outlet
   in `metadata.outlet_id`. Still open: the outlet on usage rows (usage ingestion has to accept an
   outlet first), so T sees per-outlet use.
3. notifications-api: outlet scope on provider settings, outlet brand in the email layout, merge
   handler. **Built 2026-12-24.** No new auth endpoint was needed: auth's public outlet list already
   carries `effective_brand`, which the shared cache (v0.5.12, `GetOutletBranding`) reads. Settings
   carry `outlet_id` (empty for the tenant's own) in the same unique index; a message names its outlet
   in `metadata.outlet_id` or `outlet_code`; the sender rule for an `own` outlet is the one in the
   update below. The merge handler moves S's sender settings as settings of O, S's opt-outs, users and
   devices, and with history its broadcasts, delivery log and WhatsApp inbox.
4. marketflow-api: per-outlet WhatsApp number for `own` outlets, contacts merge handler. **Merge
   handler built 2026-12-24** (marketflow-api 207c6a2, in the worker; the request and answer contract
   is shared-events v0.13.0 `tenantmerge.go`, which the next handlers use too). S's guests move to T;
   one who is already T's customer by person link, email or phone is folded into that customer and
   `crm.contact.merged` goes out under both tenants, so treasury and pos repoint in either order. S's
   WhatsApp number and contact details are kept as O's profile in T's `metadata.outlet_profiles`.
   History moves leads, campaigns, activities, chats, meetings, testimonials and tasks. Deals, nurture
   enrollments and funnel leads of S block the step with the counts (The Nook has none). Still open:
   the chat widget and inbox reading O's number, which needs requests that name their outlet (step 6).
5. treasury-api: merge handler (journals tagged O, S's API key re-pointed). **Merge handler built
   2026-12-24** (treasury-api cbc93665). Always: S's chart lines T lacks (matched by code; The Nook
   has 7, and the shared till 1100-01 stays one account), its gateways and webhook endpoints, which
   become O's own, and its bank accounts unless T holds the same number. Webhook endpoints gained
   `outlet_id`, so O's endpoint hears only O's payments, and payment and refund events carry the
   outlet. History moves journal entries renumbered with O's code (`NOOK-000001`, the old number kept
   in metadata), ledger lines onto T's accounts by code, and payments unless T holds the reference.
   S's rows in any tenant table the step does not know, a closed T period covering an S entry, or
   projects and cost centres on S's ledger block the step with the counts. S's API key needs nothing
   in treasury: the account move re-points S's apps, and treasury's 60 second key cache follows.
   **Found on the first booking after the merge (28 December 2026):** S's PayHero row became O's own,
   but it borrows T's key and holds none itself, so treasury passed over it and took the guest's
   KES 25,500 on T's paybill. The rule since then: a payment of O is collected on O's own account or
   refused, never on T's. S's bank account for the shared till had stayed behind, so moved channels
   and payments are now pointed at T's record of the same account. A KES 10 live payment on O, checked
   down to the account it landed in, belongs in the check list after every merge.
6. the-nook: outlet setting and the outlet on every platform call. **Auth part built 2026-12-24:**
   the account move binds each of S's Apps to O (App `metadata.outlet_id`, only where unset), and
   key validation and client_credentials tokens return `outlet_id`. A service can therefore scope an
   App key to its outlet without the app sending anything. Treasury's tenant API is the first to
   read it; the app still sends `CODEVERTEX_OUTLET` to services called with user tokens.
7. auth-ui: the merge wizard and the outlet brand editor.
8. Production dry run; the owner confirms; the run.

## Update 2026-12-24: who runs The Nook after the merge

The owner answered the two role questions from the production dry run (relayed by the broadcast
session, 2026-12-24):

1. Taka is now the owner of Urban Loft: her urban-loft membership was raised to `admin` and
   `superuser`, with the owner's approval. She keeps that role through the merge, so the dry run no
   longer flags her. Urban Loft's only other superuser is platform staff.
2. The Nook's shared business login joins Urban Loft limited to The Nook's outlet, never as
   superuser. An admin in auth always works the whole organisation, so the only role limited to
   one outlet that also runs it is `manager`.

I made the second answer the rule for every merge, because running the merged business should never
mean running the parent too. A newcomer whose roles in S include `admin` or `superuser` joins T as
`manager` of the moved outlets, with S's HQ as their home outlet. Their other roles stay. The dry run
shows each newcomer's `target_roles` and flags this case as `admin_limited`. The owner can raise
anyone by hand after the merge. Someone already in T keeps T's roles, as before.

## Update 2026-12-24: the sender rule for an `own` outlet, read against production

Goal 8 says an `own` outlet "stops at the outlet" for WhatsApp and email. Production shows that read
literally would cut The Nook off: in notifications it has no sender settings of its own and sends
email and SMS through the platform's shared sender today, while Urban Loft has its own SMTP,
SMS sender id and WhatsApp number. So I settled the rule as: an `own` outlet skips its parent
tenant's own settings, and keeps the platform tiers where a channel has them. Email and SMS go out
as they do today, under The Nook's own name and brand. WhatsApp has no platform tier, so it stays
"not configured" until The Nook's number is set on its outlet. Nothing ever goes out through Urban
Loft's SMTP, sender id or number for The Nook. An `inherit` outlet (a branch) reads outlet, then
tenant, then platform. Plan: notifications-api `docs/superpowers/plans/2026-12-24-tenant-merge-notifications.md`.

## Update 2026-12-26: The Nook was merged

Merge b8d036a1 moved `the-nook` into `urban-loft` as outlet THE-NOOK (the outlet kept its id). Every step finished
within about two minutes. A fresh database backup was taken first. What the run taught:

- An app built for S breaks at the merge unless it is ready. The Nook's panel accepted only members of its own
  tenant, and naming T alone would have let every member of T in, customers included. An app of an outlet must
  check the outlet: T's admins, and managers whose `outlet_ids` hold it. Prepare and deploy that before the run,
  and switch its settings right after.
- An occasion broadcast T also has stays on S. A scheduled one there reaches nobody, because S's contacts moved.
- S's STANDARD support agreement ends with its subscription, so its yearly fee stops.
