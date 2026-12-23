package mergestate

import (
	"fmt"
	"testing"
)

func TestCanMove(t *testing.T) {
	ok := [][2]Status{
		{StatusRequested, StatusMovingAccount}, {StatusRequested, StatusCancelled},
		{StatusMovingAccount, StatusWaitingServices}, {StatusMovingAccount, StatusNeedsAttention},
		{StatusWaitingServices, StatusCompleted}, {StatusWaitingServices, StatusNeedsAttention},
		{StatusNeedsAttention, StatusWaitingServices}, {StatusNeedsAttention, StatusMovingAccount},
	}
	for _, p := range ok {
		if !CanMove(p[0], p[1]) {
			t.Errorf("%s -> %s should be allowed", p[0], p[1])
		}
	}
	bad := [][2]Status{
		{StatusCompleted, StatusWaitingServices}, {StatusCancelled, StatusRequested},
		{StatusMovingAccount, StatusCancelled}, {StatusWaitingServices, StatusRequested},
		{StatusRequested, StatusCompleted}, {Status("bogus"), StatusCompleted},
	}
	for _, p := range bad {
		if CanMove(p[0], p[1]) {
			t.Errorf("%s -> %s should be refused", p[0], p[1])
		}
	}
}

func TestOverall(t *testing.T) {
	st := func(s ...StepStatus) map[string]StepState {
		out := map[string]StepState{}
		for i, v := range s {
			out[fmt.Sprintf("s%d", i)] = StepState{Status: v}
		}
		return out
	}
	cases := []struct {
		in   map[string]StepState
		want Status
	}{
		{nil, StatusCompleted},
		{st(StepDone, StepDone), StatusCompleted},
		{st(StepDone, StepRunning), StatusWaitingServices},
		{st(StepFailed, StepPending), StatusWaitingServices},
		{st(StepFailed, StepDone), StatusNeedsAttention},
	}
	for i, c := range cases {
		if got := Overall(c.in); got != c.want {
			t.Errorf("case %d: Overall = %s, want %s", i, got, c.want)
		}
	}
}

func TestOpen(t *testing.T) {
	for _, s := range []Status{StatusRequested, StatusMovingAccount, StatusWaitingServices, StatusNeedsAttention} {
		if !s.Open() {
			t.Errorf("%s should be open", s)
		}
	}
	for _, s := range []Status{StatusCompleted, StatusCancelled} {
		if s.Open() {
			t.Errorf("%s should not be open", s)
		}
	}
}
