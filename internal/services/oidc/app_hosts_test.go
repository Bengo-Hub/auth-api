package oidc

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestRedirectHosts(t *testing.T) {
	got := redirectHosts([]string{
		"https://erp.example.com/auth/callback", "https://erp.example.com/acme/auth/callback",
		"http://localhost:3000/auth/callback", "https://WWW.Shop.example/auth/callback", " ", "://bad", "/relative",
	})
	if want := []string{"erp.example.com", "shop.example"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// An app registered for sign-in may be returned to after a sign-out. The list is read again after
// five minutes, and a failed read keeps the last one, so a short database fault breaks no sign-out.
func TestAppHostsAreTheRegisteredApps(t *testing.T) {
	client := newOIDCTestClient(t)
	ctx := context.Background()
	svc := New(client, nil, nil)
	register := func(id, uri string) {
		client.OAuthClient.Create().SetClientID(id).SetName(id).SetRedirectUris([]string{uri}).SaveX(ctx)
	}
	expect := func(step string, want ...string) {
		t.Helper()
		got := slices.Sorted(slices.Values(svc.AppHosts(ctx)))
		if !slices.Equal(got, want) {
			t.Fatalf("%s: got %v, want %v", step, got, want)
		}
	}

	register("erp", "https://erp.example.com/auth/callback")
	expect("first read", "erp.example.com")
	register("pos", "https://pos.example.com/auth/callback")
	expect("kept for five minutes", "erp.example.com")
	svc.hostsAt = time.Now().Add(-appHostsTTL)
	expect("read again", "erp.example.com", "pos.example.com")
	svc.hostsAt = time.Now().Add(-appHostsTTL)
	_ = client.Close()
	expect("database away", "erp.example.com", "pos.example.com")
}
