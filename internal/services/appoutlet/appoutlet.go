// Package appoutlet reads and sets the outlet an App belongs to. An App with an outlet acts for that
// outlet only: key validation returns its outlet_id next to the tenant, and services scope what the
// App writes and reads to that outlet. The first ones are a merged business's own apps, which keep
// working for the outlet the business became (see the tenant merge spec, step 6).
package appoutlet

import (
	"maps"

	"github.com/google/uuid"
)

// MetaKey is the App metadata key holding the outlet id.
const MetaKey = "outlet_id"

// Of returns the App's outlet, or nil when the App acts for the whole tenant.
func Of(md map[string]any) *uuid.UUID {
	s, _ := md[MetaKey].(string)
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil {
		return nil
	}
	return &id
}

// With returns a copy of md with the outlet set.
func With(md map[string]any, outlet uuid.UUID) map[string]any {
	out := maps.Clone(md)
	if out == nil {
		out = map[string]any{}
	}
	out[MetaKey] = outlet.String()
	return out
}
