// Package mergestate holds the states of a tenant merge and the moves allowed between them. It
// imports nothing from ent, so the tenant_merges schema can store its StepState type.
package mergestate

import "time"

// Status is where one merge of a business (S) into another (T) stands.
type Status string

const (
	// StatusRequested: the owner confirmed the dry run; nothing has moved yet.
	StatusRequested Status = "requested"
	// StatusMovingAccount: auth is moving outlets, people, apps and keys to T.
	StatusMovingAccount Status = "moving_account"
	// StatusWaitingServices: the account move is done and the services are moving their rows.
	StatusWaitingServices Status = "waiting_services"
	// StatusCompleted: every step reported done.
	StatusCompleted Status = "completed"
	// StatusNeedsAttention: a step failed for good; the owner retries it (fix forward, no undo).
	StatusNeedsAttention Status = "needs_attention"
	// StatusCancelled: called off before anything moved.
	StatusCancelled Status = "cancelled"
)

// StepStatus is where one step of a merge stands: the account move or one service's move.
type StepStatus string

const (
	StepPending StepStatus = "pending"
	StepRunning StepStatus = "running"
	StepDone    StepStatus = "done"
	StepFailed  StepStatus = "failed"
)

// StepState is one step's record, kept so a merge can be resumed and its failures shown.
type StepState struct {
	Status    StepStatus `json:"status"`
	Attempts  int        `json:"attempts"` // requests sent to the service
	Rows      int        `json:"rows,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// moves lists, for each status, the statuses a merge may go to next. A merge is only cancelled
// before anything moved, and a finished or cancelled merge never moves again.
var moves = map[Status][]Status{
	StatusRequested:       {StatusMovingAccount, StatusCancelled},
	StatusMovingAccount:   {StatusWaitingServices, StatusNeedsAttention},
	StatusWaitingServices: {StatusCompleted, StatusNeedsAttention},
	// A retry goes back to the step that failed: the account move or the services.
	StatusNeedsAttention: {StatusWaitingServices, StatusMovingAccount},
}

// CanMove reports whether a merge in from may go to to.
func CanMove(from, to Status) bool {
	for _, s := range moves[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Open reports whether the merge is still under way, so another merge of the same businesses
// must wait.
func (s Status) Open() bool { return s != StatusCompleted && s != StatusCancelled }

// Overall is the merge status the steps add up to once the account move is done: still waiting
// while any step is pending or running, needing attention when none is and one failed, and
// completed when every step is done (or there are none).
func Overall(steps map[string]StepState) Status {
	failed := false
	for _, st := range steps {
		switch st.Status {
		case StepPending, StepRunning:
			return StatusWaitingServices
		case StepFailed:
			failed = true
		}
	}
	if failed {
		return StatusNeedsAttention
	}
	return StatusCompleted
}
