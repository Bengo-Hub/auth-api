package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
	"github.com/google/uuid"
)

// TenantMerge is one merge of a business (the source tenant) into another (the target) as one
// more outlet of the target. It records what the owner confirmed and how far each step got, so a
// merge can be resumed and every failure shown. Failures are fixed forward and a merge is never
// undone or deleted. Design: docs/superpowers/specs/2026-12-19-tenant-merge-design.md.
type TenantMerge struct {
	ent.Schema
}

// Fields of the TenantMerge.
func (TenantMerge) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(uuid.New).Immutable(),
		field.UUID("source_tenant_id", uuid.UUID{}).Immutable().Comment("The business that becomes an outlet"),
		field.UUID("target_tenant_id", uuid.UUID{}).Immutable().Comment("The business it joins"),
		field.String("status").Default(string(mergestate.StatusRequested)).
			Comment("requested | moving_account | waiting_services | completed | needs_attention | cancelled"),
		field.JSON("services", []string{}).Optional().
			Comment("Services whose history the owner ticked to move"),
		field.JSON("outlet_map", map[string]string{}).Optional().
			Comment("Source outlet id to the id of the outlet it became in the target"),
		field.JSON("report", map[string]any{}).Optional().
			Comment("The dry run the owner confirmed"),
		field.JSON("steps", map[string]mergestate.StepState{}).Optional().
			Comment("Each step (account, then one per service) with its status, attempts and last error"),
		field.String("requested_by").Comment("User id of the platform owner who confirmed it"),
		field.String("last_error").Optional().Comment("Why the merge last stopped"),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
		field.Time("completed_at").Optional().Nillable(),
	}
}

// Indexes of the TenantMerge.
func (TenantMerge) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("source_tenant_id"),
		index.Fields("target_tenant_id"),
		index.Fields("status"),
	}
}
