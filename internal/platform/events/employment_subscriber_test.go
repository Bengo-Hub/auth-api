package events

import (
	"testing"
	"time"

	eventslib "github.com/Bengo-Hub/shared-events"
	"github.com/google/uuid"
)

func TestParseEmployment(t *testing.T) {
	tenant, user, employee := uuid.New(), uuid.New(), uuid.New()
	event := func(tenantID uuid.UUID, data map[string]any) []byte {
		b, err := eventslib.NewEvent("employee.upserted", "erp", employee, tenantID, data).ToJSON()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	login := user.String()
	cases := []struct {
		name string
		data []byte
		want bool
		left bool
	}{
		{"left", event(tenant, map[string]any{"auth_user_id": login, "terminated": true, "exit_changed": true}), true, true},
		{"taken back", event(tenant, map[string]any{"auth_user_id": login, "terminated": false, "exit_changed": true}), true, false},
		{"former employee renamed", event(tenant, map[string]any{"auth_user_id": login, "terminated": true}), false, false},
		{"no login", event(tenant, map[string]any{"terminated": true, "exit_changed": true}), false, false},
		{"no company", event(uuid.Nil, map[string]any{"auth_user_id": login, "terminated": true, "exit_changed": true}), false, false},
		{"not an event", []byte("x"), false, false},
	}
	for _, c := range cases {
		got, ok := parseEmployment(c.data)
		if ok != c.want {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.want)
			continue
		}
		if ok && (got.TenantID != tenant || got.UserID != user || got.Left != c.left) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestRetryDelayGrowsToALimit(t *testing.T) {
	last := time.Duration(0)
	for tries := uint64(1); tries <= employmentMaxTries; tries++ {
		d := retryDelay(tries)
		if d < last || d > 10*time.Minute {
			t.Fatalf("try %d: %s after %s", tries, d, last)
		}
		last = d
	}
	if retryDelay(1) != 10*time.Second || last != 10*time.Minute {
		t.Fatalf("first %s, last %s", retryDelay(1), last)
	}
}
