package tenantmerge

import (
	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

// Report is the dry run of merging a business (source) into another (target): what would move,
// what collides and what blocks. It never holds a tax PIN.
type Report struct {
	Source   TenantRef      `json:"source"`
	Target   TenantRef      `json:"target"`
	Outlets  []OutletMove   `json:"outlets"`
	People   []PersonMove   `json:"people"`
	Account  AccountCounts  `json:"account"`
	Plan     PlanCheck      `json:"plan"`
	TaxPIN   TaxPINCheck    `json:"tax_pin"`
	Services []ServiceScope `json:"services"`
	// Steps are the services asked to move their part: subscriptions, then each service the
	// source subscribes to. The merge waits for exactly these (spec, "Scope of the first merge").
	Steps    []string  `json:"steps"`
	Blockers []Blocker `json:"blockers"`
	CanMerge bool      `json:"can_merge"`
}

// TenantRef names a tenant in the report.
type TenantRef struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
}

// OutletMove is one outlet of the source and the outlet it becomes in the target.
type OutletMove struct {
	SourceOutletID uuid.UUID `json:"source_outlet_id"`
	SourceCode     string    `json:"source_code"`
	SourceHQ       bool      `json:"source_hq"`
	Code           string    `json:"code"`
	CodeChanged    bool      `json:"code_changed"`
	Name           string    `json:"name"`
	Sender         string    `json:"sender"`
	// Brand is what the account move writes into the new outlet's metadata.brand.
	Brand outletbrand.Brand `json:"brand"`
}

// Person actions.
const (
	ActionJoin       = "join"        // not yet in the target: joins it with the new outlet(s)
	ActionGainOutlet = "gain_outlet" // already in the target: keeps the target's roles, gains the outlet(s)
)

// PersonMove is one active member of the source.
type PersonMove struct {
	UserID      uuid.UUID `json:"user_id"`
	Email       string    `json:"email"`
	Action      string    `json:"action"`
	SourceRoles []string  `json:"source_roles"`
	TargetRoles []string  `json:"target_roles,omitempty"`
	// RoleLower flags a person whose role in the target ranks below their role in the source. It
	// is shown for the owner to raise by hand, never changed by the merge (owner, 2026-12-19).
	RoleLower bool `json:"role_lower"`
	// AdminLimited flags a person who ran the source and joins the target as a manager of the
	// moved outlets only, never an admin of all of it (owner, 2026-12-24). TargetRoles shows the
	// roles they get. The owner can raise them by hand after the merge.
	AdminLimited bool `json:"admin_limited"`
}

// AccountCounts are the source's sign-in records the account move re-points to the target.
type AccountCounts struct {
	Apps               int `json:"apps"`
	OAuthClients       int `json:"oauth_clients"`
	IntegrationConfigs int `json:"integration_configs"`
	Domains            int `json:"domains"`
	// IntegrationsKept names the source's integrations the target already has its own of. The
	// target's copy wins and the source's stays with the merged-away business.
	IntegrationsKept []string `json:"integrations_kept"`
}

// PlanCheck is whether the target's plan has room for the source's outlets.
type PlanCheck struct {
	PlanCode      string `json:"plan_code,omitempty"`
	Exempt        bool   `json:"exempt"`
	Limit         int    `json:"limit"` // 0: no outlet limit
	TargetOutlets int    `json:"target_outlets"`
	Adding        int    `json:"adding"`
	Room          bool   `json:"room"`
}

// Tax PIN presence values.
const (
	PINOnFile  = "on_file"
	PINMissing = "missing"
)

// TaxPINCheck says whether each tenant has a tax PIN and whether they match, never the PIN.
type TaxPINCheck struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Match  bool   `json:"match"`
}

// ServiceScope is one service whose history may move. Rows stays nil until that service's own
// merge handler reports a count.
type ServiceScope struct {
	Name       string `json:"name"`
	Subscribed bool   `json:"subscribed"`
	Ticked     bool   `json:"ticked"`
	Rows       *int   `json:"rows,omitempty"`
}

// Blocker codes.
const (
	BlockSameTenant     = "same_tenant"
	BlockDemoTenant     = "demo_tenant"
	BlockSourceMerged   = "source_merged"
	BlockTargetMerged   = "target_merged"
	BlockMergeOpen      = "merge_open"
	BlockTaxPINMissing  = "tax_pin_missing"
	BlockTaxPINDiffers  = "tax_pin_differs"
	BlockPlanNoRoom     = "plan_no_room"
	BlockPlanUnverified = "plan_unverified"
)

// Blocker is one reason the merge cannot run yet, in words the owner reads.
type Blocker struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (r *Report) block(code, message string) {
	r.Blockers = append(r.Blockers, Blocker{Code: code, Message: message})
}

// BlockerCodes lists the report's blocker codes, for the audit trail.
func (r *Report) BlockerCodes() []string {
	out := make([]string, 0, len(r.Blockers))
	for _, b := range r.Blockers {
		out = append(out, b.Code)
	}
	return out
}
