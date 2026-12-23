package outletbrand

import (
	"reflect"
	"testing"

	"github.com/bengobox/auth-api/internal/ent"
)

func TestValidate(t *testing.T) {
	got, err := Validate(map[string]any{
		"name": " The Nook ", "sender": "own", "colors": map[string]any{"primary": "#0f766e"},
		"website": "https://thenook.example", "contact_email": "stay@thenook.example", "contact_phone": "+254 700 000 156",
		"logo_url": "https://cdn.example/nook.png", "contact_phone_note": nil,
	})
	if err == nil {
		t.Fatalf("an unknown key must be refused, got %v", got)
	}

	got, err = Validate(map[string]any{"name": " The Nook ", "sender": "own", "colors": map[string]any{"primary": "#0f766e"}, "website": ""})
	if err != nil {
		t.Fatalf("valid brand refused: %v", err)
	}
	want := map[string]any{"name": "The Nook", "sender": "own", "colors": map[string]any{"primary": "#0f766e"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cleaned brand = %#v, want %#v", got, want)
	}

	bad := []map[string]any{
		{"sender": "parent"},
		{"colors": map[string]any{"primary": "teal"}},
		{"colors": map[string]any{"tint": "#fff"}},
		{"colors": "#fff"},
		{"font": "Inter"},
		{"contact_email": "nope"},
		{"website": "ftp://x.example"},
		{"logo_url": "javascript:alert(1)"},
		{"name": 42},
	}
	for _, b := range bad {
		if _, err := Validate(b); err == nil {
			t.Errorf("Validate(%v) should fail", b)
		}
	}
	if _, err := Validate("The Nook"); err == nil {
		t.Error("a brand that is not an object must be refused")
	}
	if got, err := Validate(nil); got != nil || err != nil {
		t.Errorf("Validate(nil) = %v, %v; want nil, nil", got, err)
	}
}

func TestKeepStored(t *testing.T) {
	existing := map[string]any{"brand": map[string]any{"name": "The Nook"}, "contact_phones": []any{"old"}}

	next := KeepStored(map[string]any{"contact_phones": []any{"new"}}, existing)
	if b, _ := next["brand"].(map[string]any); b["name"] != "The Nook" {
		t.Fatalf("a metadata replace without brand must keep it, got %v", next)
	}
	if next := KeepStored(map[string]any{"brand": nil}, existing); next["brand"] != nil {
		t.Fatalf("brand: null must clear it, got %v", next)
	} else if _, has := next["brand"]; has {
		t.Fatalf("brand: null must remove the key, got %v", next)
	}
	next = KeepStored(map[string]any{"brand": map[string]any{"name": "Nook Cafe"}}, existing)
	if b, _ := next["brand"].(map[string]any); b["name"] != "Nook Cafe" {
		t.Fatalf("a new brand must replace the old one, got %v", next)
	}
	if KeepStored(nil, existing) != nil {
		t.Fatal("no metadata in the request means nothing to change")
	}
}

func TestEffectiveInheritsPerField(t *testing.T) {
	logo, site := "https://cdn.example/urban-loft.png", "https://urbanloft.example"
	tn := &ent.Tenant{
		Name: "Urban Loft", LogoURL: &logo, Website: &site,
		BrandColors: map[string]any{"primary": "#6b2a1b", "secondary": "#f36a0c", "accent": "#ea8022"},
		Metadata:    map[string]any{"contact_phone": "+254700000623"},
	}

	b := Effective(tn, map[string]any{"brand": map[string]any{"name": "The Nook", "colors": map[string]any{"primary": "#0f766e"}}})
	if b.Name != "The Nook" || b.Colors["primary"] != "#0f766e" || b.Colors["secondary"] != "#f36a0c" || b.Colors["accent"] != "#ea8022" {
		t.Fatalf("outlet fields must win per field and the rest come from the tenant, got %+v", b)
	}
	if b.LogoURL != logo || b.Website != site || b.Sender != SenderInherit {
		t.Fatalf("unset fields must be inherited, got %+v", b)
	}
	if b.ContactPhone != "+254700000623" {
		t.Fatalf("the tenant's metadata.contact_phone must be used when the column is empty, got %q", b.ContactPhone)
	}

	if b := Effective(tn, map[string]any{"brand": map[string]any{"sender": "own"}}); b.Sender != SenderOwn || b.Name != "Urban Loft" {
		t.Fatalf("sender own must be kept, got %+v", b)
	}
	if b := Effective(tn, nil); b.Name != "Urban Loft" || b.Sender != SenderInherit {
		t.Fatalf("an outlet without a brand shows the tenant's, got %+v", b)
	}

	// Map is what metadata.brand stores: only the fields set, and always the sender.
	m := Brand{Name: "The Nook", Sender: SenderOwn}.Map()
	if !reflect.DeepEqual(m, map[string]any{"name": "The Nook", "sender": "own"}) {
		t.Fatalf("Map() = %#v", m)
	}
}
