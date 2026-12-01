package domains

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
)

func TestDNSWaitDelayBacksOffAndIsCapped(t *testing.T) {
	w := DNSWait{Base: 30 * time.Second, Cap: time.Hour, MaxWait: 7 * 24 * time.Hour, Jitter: 0}
	last := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if d := w.delay(10*time.Second, "a.example.com", last); d != 30*time.Second {
		t.Fatalf("fresh domain: got %s, want the base 30s", d)
	}
	if d := w.delay(20*time.Minute, "a.example.com", last); d != 5*time.Minute {
		t.Fatalf("20 min old: got %s, want a quarter of the age", d)
	}
	if d := w.delay(3*24*time.Hour, "a.example.com", last); d != time.Hour {
		t.Fatalf("3 days old: got %s, want the 1h cap", d)
	}
	// Jitter adds at most its share and is the same for the same host and check.
	w.Jitter = 0.1
	a := w.delay(3*24*time.Hour, "a.example.com", last)
	b := w.delay(3*24*time.Hour, "a.example.com", last)
	if a != b || a < time.Hour || a > time.Hour+6*time.Minute {
		t.Fatalf("jittered delay %s / %s out of [1h, 1h06m] or not repeatable", a, b)
	}
}

func TestDNSWaitNormalisedFillsDefaults(t *testing.T) {
	w := DNSWait{Cap: time.Second, Base: time.Minute, Jitter: 5}.normalised()
	if w.Cap != time.Minute || w.MaxWait != 7*24*time.Hour || w.Jitter != 0.1 {
		t.Fatalf("normalised = %+v", w)
	}
}

func TestDNSCheckDueAndGiveUp(t *testing.T) {
	s := &Service{dnsWait: DNSWait{Base: 30 * time.Second, Cap: time.Hour, MaxWait: 48 * time.Hour}}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	checked := now.Add(-10 * time.Minute)

	// Never checked, or not pending: always due.
	if !s.dnsCheckDue(&ent.TenantDomain{Status: StatusPendingDNS, CreatedAt: now}, now) {
		t.Fatal("an unchecked domain must be due")
	}
	if !s.dnsCheckDue(&ent.TenantDomain{Status: StatusIssuing, CreatedAt: now.Add(-24 * time.Hour), LastCheckedAt: &checked}, now) {
		t.Fatal("issuing domains step every round")
	}
	// One day old, checked 10 minutes ago: the next check waits the 1h cap.
	old := &ent.TenantDomain{Status: StatusPendingDNS, Hostname: "x.example.com", CreatedAt: now.Add(-24 * time.Hour), LastCheckedAt: &checked}
	if s.dnsCheckDue(old, now) {
		t.Fatal("a day-old pending domain checked 10 minutes ago is not due yet")
	}
	if !s.dnsCheckDue(old, now.Add(2*time.Hour)) {
		t.Fatal("it is due once the capped delay has passed")
	}
	// Two minutes old, checked 40 s ago: base 30 s, due.
	recent := now.Add(-40 * time.Second)
	young := &ent.TenantDomain{Status: StatusPendingDNS, Hostname: "y.example.com", CreatedAt: now.Add(-2 * time.Minute), LastCheckedAt: &recent}
	if !s.dnsCheckDue(young, now) {
		t.Fatal("a fresh pending domain is checked every base interval")
	}
	// Give up only past MaxWait.
	if s.dnsGivenUp(old, now) {
		t.Fatal("one day is inside the 48h wait")
	}
	if !s.dnsGivenUp(&ent.TenantDomain{CreatedAt: now.Add(-49 * time.Hour)}, now) {
		t.Fatal("past the wait the domain is given up")
	}
}

func TestDNSRecordForUsesCNAMEOnSubdomainsOnly(t *testing.T) {
	s := &Service{originIP: "192.0.2.10"}
	if r := s.dnsRecordFor("shop.example.co.ke"); r == nil || r.Type != "A" || r.Value != "192.0.2.10" {
		t.Fatalf("no target: %+v, want the A record", r)
	}
	s.SetCNAMETarget(" Domains.Platform.example. ")
	// Target not resolving to the origin yet: still the A record.
	notYet := false
	s.targetOK, s.targetAt = &notYet, time.Now()
	if r := s.dnsRecordFor("shop.example.co.ke"); r == nil || r.Type != "A" {
		t.Fatalf("target not ready: %+v, want the A record", r)
	}
	ready := true
	s.targetOK, s.targetAt = &ready, time.Now()
	if r := s.dnsRecordFor("shop.example.co.ke"); r == nil || r.Type != "CNAME" || r.Value != "domains.platform.example" {
		t.Fatalf("subdomain: %+v, want CNAME to the target", r)
	}
	for _, apex := range []string{"example.co.ke", "example.com"} {
		if r := s.dnsRecordFor(apex); r == nil || r.Type != "A" {
			t.Fatalf("apex %s: %+v, want an A record (no CNAME at the apex)", apex, r)
		}
	}
}

func TestCheckAddLimitsDailyLimiter(t *testing.T) {
	ctx := context.Background()
	tenant := uuid.New()
	calls := 0
	s := &Service{}
	s.SetAddLimits(0, func(context.Context, uuid.UUID) (bool, error) { calls++; return calls <= 2, nil })
	for i := 0; i < 2; i++ {
		if err := s.checkAddLimits(ctx, tenant); err != nil {
			t.Fatalf("add %d: %v", i+1, err)
		}
	}
	if err := s.checkAddLimits(ctx, tenant); !errors.Is(err, ErrAddRateLimited) {
		t.Fatalf("third add: %v, want ErrAddRateLimited", err)
	}
	s.SetAddLimits(0, func(context.Context, uuid.UUID) (bool, error) { return false, errors.New("redis down") })
	if err := s.checkAddLimits(ctx, tenant); !errors.Is(err, ErrAddLimitUnknown) {
		t.Fatalf("limiter error: %v, want ErrAddLimitUnknown (fail closed)", err)
	}
}
