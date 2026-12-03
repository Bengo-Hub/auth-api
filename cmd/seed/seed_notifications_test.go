package main

import (
	"slices"
	"strings"
	"testing"
)

// notificationsGateCodes are the codes notifications-api's routes require
// (RequirePermissions(identity.Perm*) in its router; identity/domain.go). notifications-api checks
// the token's permissions before its own, so a role without these is refused.
var notificationsGateCodes = []string{
	"notifications.notifications.add",    // send
	"notifications.config.view",          // settings read
	"notifications.config.manage",        // settings write
	"notifications.billing.manage",       // top-ups
	"notifications.analytics.view",       // analytics
	"notifications.users.manage",         // users
	"notifications.whatsapp_inbox.view",  // inbox read
	"notifications.whatsapp_inbox.reply", // inbox reply
	"notifications.broadcasts.manage",    // broadcast drafts
	"notifications.broadcasts.approve",   // broadcast approval
}

// Item 23: the seed's permission catalogue holds the notifications codes and grants them to the
// notifications roles, so tokens carry what notifications-api's gates check.
func TestNotificationsCodesSeeded(t *testing.T) {
	catalogue := servicePerms["notifications"]
	if len(catalogue) == 0 {
		t.Fatal("no notifications permissions in servicePerms")
	}
	for _, code := range notificationsGateCodes {
		if !slices.Contains(catalogue, code) {
			t.Errorf("gate code %s is not in the catalogue", code)
		}
	}
	// Superuser only; superusers pass every notifications gate without it.
	if slices.Contains(catalogue, "notifications.platform.providers") {
		t.Error("notifications.platform.providers would reach every tenant admin")
	}

	// Every notifications code a role holds is in the catalogue, or seedRoles skips it silently.
	for role, codes := range rolePerms {
		for _, c := range codes {
			if strings.HasPrefix(c, "notifications.") && !slices.Contains(catalogue, c) {
				t.Errorf("%s holds %s, which is not seeded", role, c)
			}
		}
	}

	for role, want := range map[string][]string{
		"notifications_admin": notificationsGateCodes,
		"operator": {"notifications.notifications.add", "notifications.config.view", "notifications.analytics.view",
			"notifications.whatsapp_inbox.view", "notifications.whatsapp_inbox.reply", "notifications.broadcasts.manage"},
		"viewer":  {"notifications.config.view", "notifications.analytics.view", "notifications.whatsapp_inbox.view"},
		"manager": {"notifications.notifications.add", "notifications.config.manage", "notifications.whatsapp_inbox.reply", "notifications.broadcasts.manage"},
	} {
		perms := rolePerms[role]
		for _, c := range want {
			if !slices.Contains(perms, c) {
				t.Errorf("%s lacks %s", role, c)
			}
		}
	}
	// Approval, billing changes and user management stay with notifications_admin (and admin).
	for _, role := range []string{"operator", "viewer", "manager"} {
		for _, c := range []string{"notifications.broadcasts.approve", "notifications.billing.manage", "notifications.users.manage"} {
			if slices.Contains(rolePerms[role], c) {
				t.Errorf("%s must not hold %s", role, c)
			}
		}
	}
	// viewer stays read only.
	for _, c := range rolePerms["viewer"] {
		if strings.HasPrefix(c, "notifications.") && !strings.HasSuffix(c, ".view") && !strings.HasSuffix(c, ".view_own") {
			t.Errorf("viewer holds %s", c)
		}
	}
}

// The notifications roles are plain service roles under scope notifications, named as
// notifications-api pushes them; viewer stays auth's core platform role.
func TestNotificationsRoleScopes(t *testing.T) {
	for code, name := range map[string]string{"notifications_admin": "Notifications Admin", "operator": "Operator"} {
		if got := roleScope(code); got != "notifications" {
			t.Errorf("roleScope(%q) = %q", code, got)
		}
		if got := roleDisplayName(code); got != name {
			t.Errorf("roleDisplayName(%q) = %q", code, got)
		}
		if len(rolePerms[code]) == 0 || wildcardRoles[code] || platformSystemRoles[code] {
			t.Errorf("%s must be a plain service role with explicit permissions", code)
		}
	}
	if roleScope("viewer") != "platform" {
		t.Errorf("viewer scope %q", roleScope("viewer"))
	}
}
