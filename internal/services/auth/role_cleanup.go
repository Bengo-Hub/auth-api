package auth

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/auditlog"
	"github.com/bengobox/auth-api/internal/ent/role"
	"github.com/bengobox/auth-api/internal/ent/rolepermission"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/platformowner"
	"github.com/bengobox/auth-api/internal/rolesync"
)

// declarationScanLimit caps how many recent pushes of one service the report reads. A service pushes
// once per start and after each role change, so this covers months of history.
const declarationScanLimit = 200

var (
	coreRolesOnce sync.Once
	coreRoleSet   map[string]bool
)

// coreRoles is CORE_ROLES (or rolesync.DefaultCoreRoles), read once.
func coreRoles() map[string]bool {
	coreRolesOnce.Do(func() {
		coreRoleSet = map[string]bool{}
		for _, c := range rolesync.CoreRolesFromEnv() {
			coreRoleSet[c] = true
		}
	})
	return coreRoleSet
}

// IsCoreRole reports a role a service push may never re-scope or rename, and the clean-up never lists.
func IsCoreRole(code string) bool {
	return coreRoles()[code] || wildcardRoleCodes[code] || platformowner.IsRole(code)
}

// protectedRoles are the roles the unused-role report never lists: core (CORE_ROLES), customer
// (CUSTOMER_ROLES), platform owner (PLATFORM_OWNER_ROLES) and wildcard roles.
func protectedRoles() map[string]bool {
	out := map[string]bool{}
	for c := range coreRoles() {
		out[c] = true
	}
	for c := range wildcardRoleCodes {
		out[c] = true
	}
	for _, c := range memberkind.CustomerRoles() {
		out[c] = true
	}
	for _, c := range platformowner.Roles() {
		out[c] = true
	}
	return out
}

// RecordServiceRoleSync stores one push of a service's catalogue as an AuditLog row, which is what
// the unused-role report reads as "declared by". A failure is returned for the caller to log; it
// never undoes the role upsert.
func (s *Service) RecordServiceRoleSync(ctx context.Context, d rolesync.Declaration) error {
	return RecordRoleDeclaration(ctx, s.entClient, d)
}

// RecordRoleDeclaration writes a declaration with any ent client (auth's seed records its own
// catalogue through it as rolesync.SeedService).
func RecordRoleDeclaration(ctx context.Context, client *ent.Client, d rolesync.Declaration) error {
	if strings.TrimSpace(d.Service) == "" {
		return fmt.Errorf("record role declaration: service is required")
	}
	at := d.SyncedAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	return client.AuditLog.Create().
		SetAction(rolesync.ActionServiceSynced).
		SetResourceType(rolesync.ResourceType).
		SetResourceID(d.Service).
		SetOccurredAt(at).
		SetContext(d.Context()).
		Exec(ctx)
}

// ServiceSyncStatus is one service's latest role push, for the report.
type ServiceSyncStatus struct {
	Service      string    `json:"service"`
	LastSyncedAt time.Time `json:"last_synced_at"`
	Complete     bool      `json:"complete"`
	RoleCount    int       `json:"role_count"`
	Conflicts    []string  `json:"conflicts,omitempty"`
}

// CustomerMismatch is a role a service flags as customer-facing (or not) while auth's CUSTOMER_ROLES
// says otherwise. Auth's list decides; the mismatch is shown so the list or the service gets fixed.
type CustomerMismatch struct {
	RoleCode         string `json:"role_code"`
	Service          string `json:"service"`
	DeclaredCustomer bool   `json:"declared_customer"`
	AuthCustomer     bool   `json:"auth_customer"`
}

// UnusedRolesReport is the dry run of the clean-up.
type UnusedRolesReport struct {
	rolesync.Report
	Services           []ServiceSyncStatus `json:"services"`
	CustomerMismatches []CustomerMismatch  `json:"customer_mismatches"`
	ProtectedRoles     []string            `json:"protected_roles"`
	GeneratedAt        time.Time           `json:"generated_at"`
}

// roleFacts loads everything the report needs, through client (a transaction's client during a delete).
func roleFacts(ctx context.Context, client *ent.Client) (rolesync.Inputs, []ServiceSyncStatus, []CustomerMismatch, error) {
	in := rolesync.Inputs{
		Held:         map[string]bool{},
		DeclaredBy:   map[string][]string{},
		SyncedScopes: map[string]bool{},
		Protected:    protectedRoles(),
	}

	// Roles and their permission links (orphan links included).
	rows, err := client.Role.Query().Order(ent.Asc(role.FieldRoleCode)).All(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load roles: %w", err)
	}
	links, err := client.RolePermission.Query().WithPermission().All(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load role permissions: %w", err)
	}
	perms := map[string][]string{}
	for _, l := range links {
		if l.Edges.Permission != nil {
			perms[l.RoleName] = append(perms[l.RoleName], l.Edges.Permission.Code)
		}
	}
	seen := map[string]bool{}
	for _, r := range rows {
		p := perms[r.RoleCode]
		sort.Strings(p)
		if p == nil {
			p = []string{}
		}
		in.Roles = append(in.Roles, rolesync.RoleRow{Code: r.RoleCode, Name: r.Name, Scope: r.Scope,
			IsSystem: r.IsSystem, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Permissions: p})
		seen[r.RoleCode] = true
	}
	for name, p := range perms {
		if seen[name] {
			continue
		}
		sort.Strings(p)
		in.Roles = append(in.Roles, rolesync.RoleRow{Code: name, Orphan: true, Permissions: p})
	}

	// Holders: every membership whatever its status (a suspended member keeps their roles), and the
	// roles signup settings hand out.
	memberships, err := client.TenantMembership.Query().All(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load memberships: %w", err)
	}
	for _, m := range memberships {
		for _, r := range m.Roles {
			in.Held[strings.TrimSpace(r)] = true
		}
	}
	tenants, err := client.Tenant.Query().All(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load tenants: %w", err)
	}
	for _, t := range tenants {
		if r, _ := t.Metadata[tenantSelfSignupRoleKey].(string); strings.TrimSpace(r) != "" {
			in.Held[strings.TrimSpace(r)] = true
		}
	}
	clients, err := client.OAuthClient.Query().All(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load oauth clients: %w", err)
	}
	for _, c := range clients {
		if r, _ := c.Metadata[clientSelfSignupRoleKey].(string); strings.TrimSpace(r) != "" {
			in.Held[strings.TrimSpace(r)] = true
		}
	}

	// Declarations: each service's newest pushes.
	services, err := client.AuditLog.Query().
		Where(auditlog.ActionEQ(rolesync.ActionServiceSynced), auditlog.ResourceTypeEQ(rolesync.ResourceType)).
		GroupBy(auditlog.FieldResourceID).Strings(ctx)
	if err != nil {
		return in, nil, nil, fmt.Errorf("load synced services: %w", err)
	}
	sort.Strings(services)
	statuses := make([]ServiceSyncStatus, 0, len(services))
	var mismatches []CustomerMismatch
	for _, svc := range services {
		if svc == "" {
			continue
		}
		logs, err := client.AuditLog.Query().
			Where(auditlog.ActionEQ(rolesync.ActionServiceSynced), auditlog.ResourceTypeEQ(rolesync.ResourceType),
				auditlog.ResourceIDEQ(svc)).
			Order(ent.Desc(auditlog.FieldOccurredAt)).
			Limit(declarationScanLimit).All(ctx)
		if err != nil {
			return in, nil, nil, fmt.Errorf("load declarations of %s: %w", svc, err)
		}
		decls := make([]rolesync.Declaration, 0, len(logs))
		for _, l := range logs {
			decls = append(decls, rolesync.FromContext(svc, l.OccurredAt, l.Context))
		}
		declared, last, complete := rolesync.Effective(decls)
		in.SyncedScopes[svc] = true
		codes := make([]string, 0, len(declared))
		for code := range declared {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		for _, code := range codes {
			d := declared[code]
			in.DeclaredBy[code] = append(in.DeclaredBy[code], svc)
			if d.Scope != "" {
				in.SyncedScopes[d.Scope] = true
			}
			if svc != rolesync.SeedService && d.Customer != memberkind.IsCustomerRole(code) {
				mismatches = append(mismatches, CustomerMismatch{RoleCode: code, Service: svc,
					DeclaredCustomer: d.Customer, AuthCustomer: memberkind.IsCustomerRole(code)})
			}
		}
		st := ServiceSyncStatus{Service: svc, LastSyncedAt: last, Complete: complete, RoleCount: len(declared)}
		if len(decls) > 0 {
			st.Conflicts = decls[0].Conflicts
		}
		statuses = append(statuses, st)
	}
	if mismatches == nil {
		mismatches = []CustomerMismatch{}
	}
	return in, statuses, mismatches, nil
}

// UnusedRoles builds the dry-run report. It changes nothing.
func (s *Service) UnusedRoles(ctx context.Context) (*UnusedRolesReport, error) {
	in, statuses, mismatches, err := roleFacts(ctx, s.entClient)
	if err != nil {
		return nil, err
	}
	protected := make([]string, 0, len(in.Protected))
	for c := range in.Protected {
		protected = append(protected, c)
	}
	sort.Strings(protected)
	return &UnusedRolesReport{
		Report:             rolesync.Classify(in),
		Services:           statuses,
		CustomerMismatches: mismatches,
		ProtectedRoles:     protected,
		GeneratedAt:        time.Now().UTC(),
	}, nil
}

// DeletedRole is one role the clean-up removed, with the permission links detached from it.
type DeletedRole struct {
	RoleCode    string   `json:"role_code"`
	Scope       string   `json:"scope,omitempty"`
	Orphan      bool     `json:"orphan,omitempty"`
	Permissions []string `json:"permission_codes"`
}

// DeleteUnusedRoles deletes exactly the requested roles and their RolePermission rows, in one
// transaction, after re-checking each against a fresh report read inside that transaction. If any
// requested role is not in the report's Unused group (held, declared, protected, seed only, scoped to
// a service that never synced, unknown) nothing is deleted and the refusals are returned. Each
// deleted role is written to the audit log with actor.
func (s *Service) DeleteUnusedRoles(ctx context.Context, codes []string, actor audit.Entry) ([]DeletedRole, []rolesync.Refusal, error) {
	if len(codes) == 0 {
		return nil, []rolesync.Refusal{{RoleCode: "", Reason: rolesync.ReasonInvalidCode}}, nil
	}
	tx, err := s.entClient.Tx(ctx)
	if err != nil {
		return nil, nil, err
	}
	rollback := func(e error) ([]DeletedRole, []rolesync.Refusal, error) {
		_ = tx.Rollback()
		return nil, nil, e
	}
	in, _, _, err := roleFacts(ctx, tx.Client())
	if err != nil {
		return rollback(err)
	}
	rep := rolesync.Classify(in)
	if refusals := rolesync.CheckDeletable(codes, in, rep); len(refusals) > 0 {
		_ = tx.Rollback()
		return nil, refusals, nil
	}
	byCode := map[string]rolesync.RoleRow{}
	for _, r := range rep.Unused {
		byCode[r.Code] = r
	}
	deleted := make([]DeletedRole, 0, len(codes))
	for _, raw := range codes {
		code := strings.TrimSpace(raw)
		row := byCode[code]
		if _, err := tx.RolePermission.Delete().Where(rolepermission.RoleNameEQ(code)).Exec(ctx); err != nil {
			return rollback(fmt.Errorf("detach permissions of %s: %w", code, err))
		}
		if !row.Orphan {
			if _, err := tx.Role.Delete().Where(role.RoleCodeEQ(code)).Exec(ctx); err != nil {
				return rollback(fmt.Errorf("delete role %s: %w", code, err))
			}
		}
		deleted = append(deleted, DeletedRole{RoleCode: code, Scope: row.Scope, Orphan: row.Orphan, Permissions: row.Permissions})
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	for _, d := range deleted {
		e := actor
		e.Action = "auth.role.deleted_unused"
		e.Resource = "role"
		e.ResourceID = d.RoleCode
		ctxData := map[string]any{}
		for k, v := range actor.Context {
			ctxData[k] = v
		}
		ctxData["scope"] = d.Scope
		ctxData["orphan"] = d.Orphan
		ctxData["permission_codes"] = d.Permissions
		e.Context = ctxData
		s.WriteAuditLog(ctx, e)
	}
	return deleted, nil, nil
}
