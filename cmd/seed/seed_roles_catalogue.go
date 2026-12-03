package main

import (
	"context"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/passwordpolicy"
	"github.com/bengobox/auth-api/internal/ent/role"
	"github.com/bengobox/auth-api/internal/rolesync"
)

// wildcardRoles are the all-permissions roles whose permission set must never be
// edited via the admin API (they resolve to every permission at seed time).
var wildcardRoles = map[string]bool{
	"superuser":  true,
	"admin":      true,
	"superusers": true,
}

// platformSystemRoles are first-class platform roles (non-ERP, non-service).
var platformSystemRoles = map[string]bool{
	"superuser": true,
	"admin":     true,
	"developer": true,
	"manager":   true,
	"staff":     true,
	"member":    true,
	"viewer":    true,
	"customer":  true,
}

// erpRoles map 1:1 to erp-api Django groups (scope = erp).
var erpRoles = map[string]bool{
	"superusers":          true,
	"ceo":                 true,
	"coo":                 true,
	"cto":                 true,
	"hr_manager":          true,
	"hr_assistant":        true,
	"ict_manager":         true,
	"ict_officer":         true,
	"operations_manager":  true,
	"finance_manager":     true,
	"procurement_manager": true,
	"sales_manager":       true,
	"secretary":           true,
}

// posRoles are POS/hospitality staff roles (scope = pos).
var posRoles = map[string]bool{
	"cashier":      true,
	"waiter":       true,
	"kitchen":      true,
	"bar":          true,
	"barista":      true,
	"receptionist": true,
	"pharmacist":   true,
}

// logisticsRoles are delivery/field roles (scope = logistics).
var logisticsRoles = map[string]bool{
	"rider":                true,
	"driver":               true,
	"delivery_coordinator": true,
	"technician":           true,
}

// ispRoles are ISP-billing provider/subscriber roles (scope = isp). isp-billing
// maps these global role names to its own fine-grained isp.*.* RBAC locally.
var ispRoles = map[string]bool{
	"isp_admin":      true,
	"isp_technician": true,
	"isp_customer":   true,
	"isp_viewer":     true,
}

// hospitalRoles are hospital-service staff roles (scope = hospital, the scope of the hospital use
// case's hospital-api). Without it they fell to platform, and a hospital tenant's role editor
// showed doctor only once a member already held it. Fine-grained hospital.* permissions stay in
// hospital-api's own RBAC.
var hospitalRoles = map[string]bool{
	"doctor":        true,
	"nurse":         true,
	"records_clerk": true,
}

// hadiaRoles are Hadia's staff roles (scope = hadia), named as hadia-api's role push names them so
// a reseed and the push agree (hadia-api internal/modules/rbac/catalog.go).
var hadiaRoles = map[string]string{
	"hadia_admin":   "Hadia administrator",
	"hadia_finance": "Hadia finance",
	"hadia_support": "Hadia support",
	// The gate role everyone invited to the console holds: it carries no hadia.* permission and exists so
	// the tenant's MFA policy covers them. Their real roles are held in hadia-api.
	"hadia_staff": "Hadia staff",
}

// marketflowRoles are MarketFlow's SSO roles (scope = marketflow), named as marketflow-api's role
// push names them so a reseed and the push agree (marketflow-api internal/modules/rbac/auth_roles.go).
// marketflow-api maps each to its own local role; none of them is admin tier in auth.
// marketflow_reviewer is the least-privilege Meta App Review account: marketflow-api limits it to an
// explicit allow-list of the endpoints Meta's reviewers test.
var marketflowRoles = map[string]string{
	"marketflow_admin":    "MarketFlow admin",
	"marketflow_member":   "MarketFlow member",
	"marketflow_reviewer": "MarketFlow app reviewer",
}

// projectsRoles are the projects service's SSO roles (scope = projects). client is the client
// portal role: people a firm invites to follow its projects, who sign in through the
// projects-portal OAuth client (self_signup_role client). projects-api maps it to its portal-only
// local role. Scoped to projects, so access gives a client the projects service and nothing else.
var projectsRoles = map[string]string{
	"client": "Projects client",
}

// notificationsRoles are notifications-api's staff roles (scope = notifications), named as its role
// push names them (notifications-api internal/modules/rbac/sso_catalogue.go). Its viewer role is
// auth's core viewer and keeps scope platform.
var notificationsRoles = map[string]string{
	"notifications_admin": "Notifications Admin",
	"operator":            "Operator",
}

// roleScope infers a coarse scope grouping for a role code.
func roleScope(code string) string {
	switch {
	case notificationsRoles[code] != "":
		return "notifications"
	case projectsRoles[code] != "":
		return "projects"
	case marketflowRoles[code] != "":
		return "marketflow"
	case erpRoles[code]:
		return "erp"
	case posRoles[code]:
		return "pos"
	case logisticsRoles[code]:
		return "logistics"
	case ispRoles[code]:
		return "isp"
	case hadiaRoles[code] != "":
		return "hadia"
	case hospitalRoles[code]:
		return "hospital"
	case platformSystemRoles[code]:
		return "platform"
	default:
		return "platform"
	}
}

// roleDisplayName turns a snake_case role code into a Title Case display name.
func roleDisplayName(code string) string {
	if name := hadiaRoles[code]; name != "" {
		return name
	}
	if name := marketflowRoles[code]; name != "" {
		return name
	}
	if name := projectsRoles[code]; name != "" {
		return name
	}
	if name := notificationsRoles[code]; name != "" {
		return name
	}
	parts := strings.Split(code, "_")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}

// seedRolesCatalogue upserts a metadata-only Role row for every role defined in
// rolePerms. The Role entity is DECOUPLED from RolePermission — the join is by
// value (role_code == role_name). All seeded roles are marked is_system=true so
// they cannot be edited/deleted via the admin API (only custom, admin-created
// roles are mutable). Idempotent.
func seedRolesCatalogue(ctx context.Context, client *ent.Client) error {
	log.Println("Seeding role catalogue (metadata-only Role rows)...")
	for code := range rolePerms {
		scope := roleScope(code)
		name := roleDisplayName(code)
		existing, err := client.Role.Query().Where(role.RoleCodeEQ(code)).Only(ctx)
		if err == nil && existing != nil {
			// Keep metadata fresh but preserve is_system invariant.
			_, uErr := existing.Update().
				SetName(name).
				SetScope(scope).
				SetIsSystem(true).
				Save(ctx)
			if uErr != nil {
				log.Printf("  ⚠️  update role %s: %v", code, uErr)
			}
			continue
		}
		if !ent.IsNotFound(err) && err != nil {
			log.Printf("  ⚠️  query role %s: %v", code, err)
			continue
		}
		_, cErr := client.Role.Create().
			SetRoleCode(code).
			SetName(name).
			SetScope(scope).
			SetIsSystem(true).
			Save(ctx)
		if cErr != nil {
			log.Printf("  ⚠️  create role %s: %v", code, cErr)
			continue
		}
		log.Printf("  ✓ Role catalogue entry: %s (scope=%s)", code, scope)
	}
	recordSeedDeclaration(ctx, client)
	return nil
}

// recordSeedDeclaration records the seed's own catalogue as service rolesync.SeedService, so the
// unused-role report (GET /api/v1/admin/roles/unused) can tell a role auth seeds (it would come back
// on the next start if deleted) from one nobody declares. Best effort: a failure is only logged.
func recordSeedDeclaration(ctx context.Context, client *ent.Client) {
	codes := make([]string, 0, len(rolePerms))
	for code := range rolePerms {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	decl := rolesync.Declaration{Service: rolesync.SeedService, Complete: true, SyncedAt: time.Now().UTC()}
	for _, code := range codes {
		decl.Roles = append(decl.Roles, rolesync.DeclaredRole{Code: code, Scope: roleScope(code)})
	}
	if err := client.AuditLog.Create().
		SetAction(rolesync.ActionServiceSynced).
		SetResourceType(rolesync.ResourceType).
		SetResourceID(rolesync.SeedService).
		SetOccurredAt(decl.SyncedAt).
		SetContext(decl.Context()).
		Exec(ctx); err != nil {
		log.Printf("  ⚠️  record seed role declaration: %v", err)
	}
}

// seedDefaultPasswordPolicy ensures a single platform-wide PasswordPolicy row
// (tenant_id = NULL) exists. Idempotent — never overwrites an admin-tuned policy.
func seedDefaultPasswordPolicy(ctx context.Context, client *ent.Client) error {
	exists, err := client.PasswordPolicy.Query().
		Where(passwordpolicy.TenantIDIsNil()).
		Exist(ctx)
	if err != nil {
		return err
	}
	if exists {
		log.Println("Default password policy already present; skipping.")
		return nil
	}
	_, err = client.PasswordPolicy.Create().
		SetMinLength(8).
		SetRequireUpper(true).
		SetRequireLower(true).
		SetRequireDigit(true).
		SetRequireSymbol(false).
		SetExpiryDays(0).
		SetReuseBlockCount(0).
		Save(ctx)
	if err != nil {
		return err
	}
	log.Println("  ✓ Seeded default platform password policy")
	return nil
}
