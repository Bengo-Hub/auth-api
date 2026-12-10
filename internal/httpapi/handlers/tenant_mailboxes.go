package handlers

import (
	"fmt"
	"net/mail"
	"strings"
)

// MetadataKeyMailboxes is the tenant metadata key holding the business's dedicated mailboxes
// (owner, 10 December 2026):
//
//	"mailboxes": {"sales": "sales@shop.co.ke", "legal": "legal@shop.co.ke", "billing": "accounts@shop.co.ke"}
//
// Every field is optional. A service that needs one of these addresses uses it when it is set and
// the tenant's contact_email otherwise, so a business with one inbox sets nothing here. Lead and
// booking alerts go to sales, privacy and legal notices to legal, invoices and payment notices to
// billing. The support address stays in the "support" key with the support phone and WhatsApp.
// Edited with the rest of the profile through the tenant update, by the same tenant admins.
const MetadataKeyMailboxes = "mailboxes"

// TenantMailboxKinds are the mailboxes a business can name, in the order forms show them.
var TenantMailboxKinds = []string{"sales", "legal", "billing"}

// normalizeTenantMailboxes validates the submitted mailboxes and returns the clean object to store.
// The object is replaced as a whole. null, or every field blank, returns nil (the key is removed and
// every service uses the contact email).
func normalizeTenantMailboxes(submitted any) (map[string]any, error) {
	if submitted == nil {
		return nil, nil
	}
	in, ok := submitted.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mailboxes must be an object with sales, legal and billing")
	}
	clean := map[string]any{}
	for k, raw := range in {
		if !isMailboxKind(k) {
			return nil, fmt.Errorf("mailboxes.%s is not a mailbox (use sales, legal or billing)", k)
		}
		if raw == nil {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("mailboxes.%s must be text", k)
		}
		email := strings.ToLower(strings.TrimSpace(s))
		if email == "" {
			continue
		}
		if !validMailbox(email) {
			return nil, fmt.Errorf("mailboxes.%s is not a valid email address", k)
		}
		clean[k] = email
	}
	if len(clean) == 0 {
		return nil, nil
	}
	return clean, nil
}

func isMailboxKind(k string) bool {
	for _, kind := range TenantMailboxKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// validMailbox accepts a bare address with a dotted domain, at most 254 characters.
func validMailbox(email string) bool {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(email) > maxSupportEmailLen {
		return false
	}
	return strings.Contains(email[strings.LastIndex(email, "@")+1:], ".")
}

// applyTenantMailboxesMetadata validates a submitted mailboxes value into metadata: a valid value is
// stored, an empty one removes the key. The error is the 400 message.
func applyTenantMailboxesMetadata(metadata map[string]any, submitted any) error {
	clean, err := normalizeTenantMailboxes(submitted)
	if err != nil {
		return err
	}
	if clean == nil {
		delete(metadata, MetadataKeyMailboxes)
		return nil
	}
	metadata[MetadataKeyMailboxes] = clean
	return nil
}

// tenantMailboxesPayload is the mailboxes as published on auth.tenant.created/updated: every kind,
// empty when unset, so a consumer can tell "cleared" from "not sent".
func tenantMailboxesPayload(meta map[string]any) map[string]any {
	out := map[string]any{}
	stored, _ := meta[MetadataKeyMailboxes].(map[string]any)
	for _, k := range TenantMailboxKinds {
		s, _ := stored[k].(string)
		out[k] = s
	}
	return out
}
