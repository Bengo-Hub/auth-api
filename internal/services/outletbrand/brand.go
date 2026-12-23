// Package outletbrand is an outlet's own brand and sender, kept in the outlet's metadata.brand.
// What an outlet does not set comes from its tenant when the brand is read, never copied, so a
// tenant brand change reaches every outlet that has not customised that field. A sub-business
// (The Nook under Urban Loft) sets sender "own" so it never sends as its parent.
// Design: docs/superpowers/specs/2026-12-19-tenant-merge-design.md, "Goal 8".
package outletbrand

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/pkg/imageutil"
)

// MetadataKey is the outlet metadata key that holds the brand.
const MetadataKey = "brand"

// Sender policies. inherit (the default) lets a branch send from its tenant's number and address;
// own makes the outlet send only from its own, and "not configured" when it has none.
const (
	SenderInherit = "inherit"
	SenderOwn     = "own"
)

const maxNameLen = 120

var (
	colorKeys   = map[string]bool{"primary": true, "secondary": true, "accent": true}
	hexColor    = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	phoneChars  = regexp.MustCompile(`^\+?[0-9 ()\-]{7,32}$`)
	stringKeys  = []string{"name", "logo_url", "website", "contact_email", "contact_phone", "sender"}
	allowedKeys = map[string]bool{"colors": true}
)

func init() {
	for _, k := range stringKeys {
		allowedKeys[k] = true
	}
}

// Brand is an outlet's effective brand: what customers see and how it sends.
type Brand struct {
	Name         string            `json:"name,omitempty"`
	LogoURL      string            `json:"logo_url,omitempty"`
	Colors       map[string]string `json:"colors,omitempty"`
	Website      string            `json:"website,omitempty"`
	ContactEmail string            `json:"contact_email,omitempty"`
	ContactPhone string            `json:"contact_phone,omitempty"`
	Sender       string            `json:"sender"`
}

// Map is the brand as metadata.brand stores it: only the fields that are set, and the sender.
func (b Brand) Map() map[string]any {
	out := map[string]any{"sender": b.Sender}
	if out["sender"] == "" {
		out["sender"] = SenderInherit
	}
	for k, v := range map[string]string{"name": b.Name, "logo_url": b.LogoURL, "website": b.Website,
		"contact_email": b.ContactEmail, "contact_phone": b.ContactPhone} {
		if v != "" {
			out[k] = v
		}
	}
	if len(b.Colors) > 0 {
		c := map[string]any{}
		for k, v := range b.Colors {
			c[k] = v
		}
		out["colors"] = c
	}
	return out
}

// Validate checks a submitted metadata.brand and returns it cleaned: strings trimmed, empty values
// dropped, a data: logo compressed. nil means no brand.
func Validate(raw any) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	in, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("brand must be an object")
	}
	out := map[string]any{}
	for k, v := range in {
		if !allowedKeys[k] {
			return nil, fmt.Errorf("brand: unknown field %q", k)
		}
		if k == "colors" {
			colors, err := validColors(v)
			if err != nil {
				return nil, err
			}
			if len(colors) > 0 {
				out[k] = colors
			}
			continue
		}
		s, err := validString(k, v)
		if err != nil {
			return nil, err
		}
		if s != "" {
			out[k] = s
		}
	}
	return out, nil
}

func validString(k string, v any) (string, error) {
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("brand: %s must be text", k)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	switch k {
	case "name":
		if len([]rune(s)) > maxNameLen {
			return "", fmt.Errorf("brand: name is longer than %d characters", maxNameLen)
		}
	case "sender":
		if s != SenderInherit && s != SenderOwn {
			return "", fmt.Errorf("brand: sender must be %q or %q", SenderInherit, SenderOwn)
		}
	case "website":
		if !webURL(s) {
			return "", fmt.Errorf("brand: website must be an http or https address")
		}
	case "contact_email":
		if a, err := mail.ParseAddress(s); err != nil || a.Address != s {
			return "", fmt.Errorf("brand: contact_email is not an email address")
		}
	case "contact_phone":
		if !phoneChars.MatchString(s) {
			return "", fmt.Errorf("brand: contact_phone is not a phone number")
		}
	case "logo_url":
		if !strings.HasPrefix(s, "data:image/") && !webURL(s) {
			return "", fmt.Errorf("brand: logo_url must be an image or an http or https address")
		}
		return imageutil.ValidateAndCompressLogoURL(s)
	}
	return s, nil
}

func validColors(v any) (map[string]any, error) {
	if v == nil {
		return nil, nil
	}
	in, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("brand: colors must be an object of primary, secondary and accent")
	}
	out := map[string]any{}
	for k, c := range in {
		if !colorKeys[k] {
			return nil, fmt.Errorf("brand: unknown colour %q (use primary, secondary or accent)", k)
		}
		s, _ := c.(string)
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !hexColor.MatchString(s) {
			return nil, fmt.Errorf("brand: colour %s must be a hex value like #0f766e", k)
		}
		out[k] = s
	}
	return out, nil
}

func webURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// KeepStored makes a metadata replace keep the stored brand unless the request names it: next
// without a brand key gets the existing brand, and "brand": null removes it. nil next means the
// request changes no metadata.
func KeepStored(next, existing map[string]any) map[string]any {
	if next == nil {
		return nil
	}
	v, named := next[MetadataKey]
	switch {
	case !named:
		if old, ok := existing[MetadataKey]; ok {
			next[MetadataKey] = old
		}
	case v == nil:
		delete(next, MetadataKey)
	}
	return next
}

// FromTenant is the tenant's own brand, what an outlet without a brand of its own shows.
func FromTenant(t *ent.Tenant) Brand {
	b := Brand{Sender: SenderInherit}
	if t == nil {
		return b
	}
	b.Name = t.Name
	b.LogoURL = deref(t.LogoURL)
	b.Website = deref(t.Website)
	b.ContactEmail = deref(t.ContactEmail)
	b.ContactPhone = deref(t.ContactPhone)
	if b.ContactPhone == "" {
		// Some businesses only have the phone in metadata (The Nook, 23 Dec 2026).
		b.ContactPhone, _ = t.Metadata["contact_phone"].(string)
	}
	for k, v := range t.BrandColors {
		if s, ok := v.(string); ok && colorKeys[k] && s != "" {
			if b.Colors == nil {
				b.Colors = map[string]string{}
			}
			b.Colors[k] = s
		}
	}
	return b
}

// Effective is the brand an outlet shows: each field the outlet sets in metadata.brand, the
// tenant's for the rest. Colours are merged one by one.
func Effective(t *ent.Tenant, outletMeta map[string]any) Brand {
	b := FromTenant(t)
	own, _ := outletMeta[MetadataKey].(map[string]any)
	for field, dst := range map[string]*string{"name": &b.Name, "logo_url": &b.LogoURL, "website": &b.Website,
		"contact_email": &b.ContactEmail, "contact_phone": &b.ContactPhone} {
		if s, _ := own[field].(string); s != "" {
			*dst = s
		}
	}
	if colors, ok := own["colors"].(map[string]any); ok {
		for k, v := range colors {
			if s, ok := v.(string); ok && colorKeys[k] && s != "" {
				if b.Colors == nil {
					b.Colors = map[string]string{}
				}
				b.Colors[k] = s
			}
		}
	}
	if s, _ := own["sender"].(string); s == SenderOwn {
		b.Sender = SenderOwn
	}
	return b
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
