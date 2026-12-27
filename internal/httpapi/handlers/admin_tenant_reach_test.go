package handlers

import (
	"testing"

	"github.com/bengobox/auth-api/internal/ent"
)

func strp(s string) *string { return &s }

func TestPickBroadcastContactsOrder(t *testing.T) {
	tn := &ent.Tenant{ContactEmail: strp("info@urbanloft.co.ke"), ContactPhone: strp("+254700111222")}
	hq := &ent.Outlet{Metadata: map[string]any{
		"contact_phones": []any{map[string]any{"label": "Front desk", "value": "0700333444"}},
		"email":          "branch@urbanloft.co.ke",
	}}
	admins := []reachPerson{
		{firstName: "Grace", emails: []string{"grace@urbanloft.co.ke"}, phones: []string{"+254711000001"}},
		{firstName: "Titus", owner: true, emails: []string{"titus@urbanloft.co.ke"}, phones: []string{"0722000002"}},
		{firstName: "Ann"}, // nothing verified: contributes nothing
	}
	// The tenant contact is a verified account address; the branch email belongs to nobody.
	emails, phones := pickBroadcastContacts(admins, tn, hq, map[string]bool{"info@urbanloft.co.ke": true})

	wantEmails := []string{"titus@urbanloft.co.ke", "grace@urbanloft.co.ke", "info@urbanloft.co.ke"}
	if len(emails) != len(wantEmails) {
		t.Fatalf("emails %+v", emails)
	}
	for i, w := range wantEmails {
		if emails[i].Address != w {
			t.Errorf("email %d = %s, want %s", i, emails[i].Address, w)
		}
	}
	if emails[0].Source != "owner" || emails[0].FirstName != "Titus" || !emails[0].Verified {
		t.Errorf("owner comes first, verified, greeted by name: %+v", emails[0])
	}
	if emails[2].Source != "tenant" || !emails[2].Verified {
		t.Errorf("a verified tenant contact is listed as verified: %+v", emails[2])
	}
	wantPhones := []string{"0722000002", "+254711000001", "+254700111222", "0700333444"}
	for i, w := range wantPhones {
		if phones[i].Address != w {
			t.Errorf("phone %d = %s, want %s", i, phones[i].Address, w)
		}
	}
}

func TestPickBroadcastContactsDedupesAndFallsBack(t *testing.T) {
	// The owner's verified phone is also the tenant phone: listed once, as the owner's.
	tn := &ent.Tenant{ContactPhone: strp("+254722000002")}
	admins := []reachPerson{{firstName: "Titus", owner: true, phones: []string{"0722000002"}}}
	_, phones := pickBroadcastContacts(admins, tn, nil, nil)
	if len(phones) != 1 || phones[0].Source != "owner" {
		t.Fatalf("phones %+v", phones)
	}
	// No admins with verified contacts: the tenant's own contact is used when it is verified.
	emails, _ := pickBroadcastContacts(nil, &ent.Tenant{ContactEmail: strp("Hello@Shop.ke")}, nil, map[string]bool{"hello@shop.ke": true})
	if len(emails) != 1 || emails[0].Source != "tenant" {
		t.Fatalf("emails %+v", emails)
	}
	// An unverified tenant contact email is never used.
	if emails, _ := pickBroadcastContacts(nil, &ent.Tenant{ContactEmail: strp("owner@gmail.com")}, nil, nil); len(emails) != 0 {
		t.Fatalf("unverified contact email must be left out: %+v", emails)
	}
}

func TestFirstNameOf(t *testing.T) {
	if f, full := firstNameOf(map[string]any{"name": "Titus Owuor"}); f != "Titus" || full != "Titus Owuor" {
		t.Errorf("got %q %q", f, full)
	}
	if f, _ := firstNameOf(map[string]any{"first_name": "Amina", "name": "A. Hassan"}); f != "Amina" {
		t.Errorf("first_name wins: %q", f)
	}
	if f, full := firstNameOf(map[string]any{}); f != "" || full != "" {
		t.Errorf("empty profile: %q %q", f, full)
	}
}

// A phone sign-up's minted login email is marked verified by its OTP but is never a mailbox: it
// must not be listed, so the person's real verified address comes first.
func TestVerifiedContactsSkipsPlaceholderEmails(t *testing.T) {
	u := &ent.User{Email: "p254700000001@placeholder.local", EmailVerified: true}
	u.Edges.Emails = []*ent.UserEmail{{Email: "real@gmail.com", IsVerified: true}}
	emails, _ := verifiedContacts(u)
	if len(emails) != 1 || emails[0] != "real@gmail.com" {
		t.Fatalf("emails = %v, want [real@gmail.com]", emails)
	}
	tn := &ent.Tenant{ContactEmail: strp("p254700000001@placeholder.local")}
	got, _ := pickBroadcastContacts(nil, tn, nil, map[string]bool{"p254700000001@placeholder.local": true})
	if len(got) != 0 {
		t.Errorf("placeholder tenant contact listed: %v", got)
	}
}

// Numbers on file that are not proven still reach the business, after every proven and business
// number: the metadata WhatsApp number of an FBO tenant (empty contact_phone column), then the
// owner's unverified primary phone and profile phone (WhatsApp "Not used" bug, 23 Dec 2026).
func TestPickBroadcastContactsPhoneFallbacks(t *testing.T) {
	tn := &ent.Tenant{Metadata: map[string]any{"whatsapp_number": "+254711000633", "contact_phone": "0711000633", "phone": "0711000999"}}
	hq := &ent.Outlet{Metadata: map[string]any{"phone": "0700333444"}}
	admins := []reachPerson{
		{firstName: "Grace", otherPhones: []string{"0722000555"}},
		{firstName: "Regina", owner: true, otherPhones: []string{"0733000111", "0733000222"}},
	}
	_, phones := pickBroadcastContacts(admins, tn, hq, nil)
	want := []string{"tenant:+254711000633", "tenant:0711000999", "main_outlet:0700333444", "owner:0733000111", "owner:0733000222", "admin:0722000555"}
	if len(phones) != len(want) {
		t.Fatalf("phones %+v", phones)
	}
	for i, w := range want {
		if phones[i].Source+":"+phones[i].Address != w || phones[i].Verified {
			t.Errorf("phone %d = %s:%s verified=%v, want %s unverified", i, phones[i].Source, phones[i].Address, phones[i].Verified, w)
		}
	}
	if phones[3].FirstName != "Regina" {
		t.Errorf("an owner's own number greets them by name: %+v", phones[3])
	}
	// A proven number always comes before the business and unproven ones.
	admins = append(admins, reachPerson{firstName: "Ann", phones: []string{"0744000001"}})
	if _, phones = pickBroadcastContacts(admins, tn, hq, nil); phones[0].Address != "0744000001" || !phones[0].Verified {
		t.Errorf("proven number first: %+v", phones[0])
	}
}

func TestUnprovenPhones(t *testing.T) {
	u := &ent.User{Profile: map[string]any{"phone": " 0733000111 "}}
	u.Edges.Phones = []*ent.UserPhone{
		{Phone: "0733000999", IsVerified: true},
		{Phone: "0733000222"},
		{Phone: "0733000333", IsPrimary: true},
	}
	got := unprovenPhones(u)
	want := []string{"0733000333", "0733000222", "0733000111"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestPeopleNamesListsOwnersFirstAndTidy(t *testing.T) {
	got := peopleNames([]reachPerson{
		{fullName: "Mary  Admin "},
		{fullName: "Akinyi OTIENO Otieno", owner: true},
		{fullName: "mary admin"},
		{fullName: ""},
	})
	if len(got) != 2 || got[0] != "Akinyi Otieno" || got[1] != "Mary Admin" {
		t.Fatalf("got %q", got)
	}
}
