# Tenant merge: one business becomes an outlet of another

Date: 2026-12-19. Owner: platform owner (Codevertex). Status: approved by the owner 2026-12-19; build deferred until Taka confirms the
Nook merge. Paid time left on S's plan is not refunded (owner, 2026-12-19).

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
