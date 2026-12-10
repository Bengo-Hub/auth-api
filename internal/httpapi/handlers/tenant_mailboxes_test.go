package handlers

import "testing"

func TestNormalizeTenantMailboxes(t *testing.T) {
	got, err := normalizeTenantMailboxes(map[string]any{"sales": " Sales@Shop.co.ke ", "legal": "", "billing": nil})
	if err != nil {
		t.Fatalf("valid mailboxes refused: %v", err)
	}
	if got["sales"] != "sales@shop.co.ke" || len(got) != 1 {
		t.Fatalf("got %v, want only sales lower-cased", got)
	}

	if got, err := normalizeTenantMailboxes(map[string]any{"sales": ""}); err != nil || got != nil {
		t.Fatalf("all blank should clear: got %v, %v", got, err)
	}
	if got, err := normalizeTenantMailboxes(nil); err != nil || got != nil {
		t.Fatalf("null should clear: got %v, %v", got, err)
	}

	for name, in := range map[string]any{
		"unknown kind":  map[string]any{"marketing": "m@shop.co.ke"},
		"not an object": "sales@shop.co.ke",
		"not text":      map[string]any{"sales": 5},
		"display name":  map[string]any{"sales": "Sales <sales@shop.co.ke>"},
		"no dot":        map[string]any{"legal": "legal@localhost"},
	} {
		if _, err := normalizeTenantMailboxes(in); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestTenantMailboxesPayload(t *testing.T) {
	out := tenantMailboxesPayload(map[string]any{MetadataKeyMailboxes: map[string]any{"sales": "s@x.co"}})
	if out["sales"] != "s@x.co" || out["legal"] != "" || out["billing"] != "" {
		t.Fatalf("payload = %v", out)
	}
	if out := tenantMailboxesPayload(nil); len(out) != 3 {
		t.Fatalf("empty payload should list every kind: %v", out)
	}
}

func TestApplyTenantMailboxesMetadata(t *testing.T) {
	meta := map[string]any{MetadataKeyMailboxes: map[string]any{"sales": "old@x.co"}}
	if err := applyTenantMailboxesMetadata(meta, map[string]any{"sales": ""}); err != nil {
		t.Fatal(err)
	}
	if _, ok := meta[MetadataKeyMailboxes]; ok {
		t.Fatal("blank mailboxes should remove the key")
	}
	if err := applyTenantMailboxesMetadata(meta, map[string]any{"billing": "bad"}); err == nil {
		t.Fatal("bad address accepted")
	}
}
