package remediation

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/example/autostream-observability/internal/store"
)

func fixturePlan(actionType string, status string) (FixtureLocalAttemptRequest, store.RemediationAction, LocalTransitionState) {
	req := FixtureLocalAttemptRequest{AttemptID: "attempt-1", ActionID: "action-1", IncidentID: "incident-1", ActionType: actionType, Operation: "execute",
		ExpectedMode: ModeSafeAuto, ExpectedStatus: status, ExpectedRevision: 1, Fence: 2, AuditCorrelationID: "audit-1"}
	action := store.RemediationAction{ID: req.ActionID, IncidentID: req.IncidentID, Action: actionType, Mode: req.ExpectedMode, Status: status, SafeAuto: true}
	return req, action, LocalTransitionState{Revision: 1, Fence: 1, StaleWarning: true}
}

func TestWS504FixtureLocalPlanThreeActions(t *testing.T) {
	for _, tt := range []struct {
		action               string
		refresh, diagnostics int64
		stale                bool
	}{
		{"refresh_service_status", 1, 0, true}, {"rerun_diagnostics", 0, 1, true}, {"clear_stale_warning", 0, 0, false},
	} {
		t.Run(tt.action, func(t *testing.T) {
			req, a, state := fixturePlan(tt.action, "suggested")
			out, err := planFixtureLocalAttempt(req, a, state)
			if err != nil || !out.SyntheticOnly || out.Replayed || out.Action.Status != "executed" ||
				out.Action.Result != "observability_local_transition_recorded" || out.State.Revision != 2 || out.State.Fence != 2 ||
				out.State.StatusRefreshRevision != tt.refresh || out.State.DiagnosticsRevision != tt.diagnostics || out.State.StaleWarning != tt.stale {
				t.Fatalf("limited local plan failed: %v", err)
			}
			if state.Revision != 1 || state.Fence != 1 || state.StatusRefreshRevision != 0 || state.DiagnosticsRevision != 0 || !state.StaleWarning {
				t.Fatal("input state changed")
			}
		})
	}
}

func TestWS504FixtureLocalPlanApprovalAndNoop(t *testing.T) {
	req, a, state := fixturePlan("restart_worker", "pending_approval")
	req.Operation = "approve"
	req.ExpectedMode = ModeManualApproval
	a.Mode = req.ExpectedMode
	a.SafeAuto = false
	a.RequiresApproval = true
	approved, err := planFixtureLocalAttempt(req, a, state)
	if err != nil || approved.Action.Status != "approved" || approved.State.Revision != 2 {
		t.Fatalf("approval failed: %v", err)
	}
	req.AttemptID = "attempt-2"
	req.Operation = "execute"
	req.ExpectedStatus = "approved"
	req.ExpectedRevision = 2
	req.Fence = 3
	out, err := planFixtureLocalAttempt(req, approved.Action, approved.State)
	if err != nil || out.Action.Result != "recorded_noop" || out.State.Revision != 3 || out.State.Fence != 3 ||
		out.State.StatusRefreshRevision != 0 || out.State.DiagnosticsRevision != 0 || !out.State.StaleWarning {
		t.Fatalf("recorded noop failed: %v", err)
	}
}

func TestWS504FixtureLocalPlanNegative(t *testing.T) {
	for _, name := range []string{"stale-revision", "stale-fence", "wrong-incident", "wrong-status", "suggest-only", "disabled", "manual-approval", "dangerous", "unknown-action", "external-retry", "terminal"} {
		t.Run(name, func(t *testing.T) {
			req, a, state := fixturePlan("refresh_service_status", "suggested")
			switch name {
			case "stale-revision":
				req.ExpectedRevision = 2
			case "stale-fence":
				req.Fence = 1
			case "wrong-incident":
				req.IncidentID = "different-inc"
			case "wrong-status":
				req.ExpectedStatus = "approved"
			case "suggest-only":
				req.ExpectedMode = ModeSuggestOnly
				a.Mode = req.ExpectedMode
			case "disabled":
				req.ExpectedMode = ModeDisabled
				a.Mode = req.ExpectedMode
			case "manual-approval":
				req.ExpectedMode = ModeManualApproval
				a.Mode = req.ExpectedMode
				a.RequiresApproval = true
			case "dangerous":
				req.ActionType = "delete_archives"
				a.Action = req.ActionType
			case "unknown-action":
				req.ActionType = "unknown"
				a.Action = req.ActionType
			case "external-retry":
				req.ActionType = "retry_package_remux"
				a.Action = req.ActionType
			case "terminal":
				req.ExpectedStatus = "executed"
				a.Status = req.ExpectedStatus
			}
			_, err := planFixtureLocalAttempt(req, a, state)
			if !errors.Is(err, ErrFixtureAttemptConflict) && !errors.Is(err, ErrFixtureAttemptRefused) {
				t.Fatalf("expected fail closed, got %v", err)
			}
			if state.Revision != 1 || state.Fence != 1 || state.StatusRefreshRevision != 0 || state.DiagnosticsRevision != 0 || !state.StaleWarning {
				t.Fatal("input state changed")
			}
		})
	}
}

func TestWS504FixtureAttemptImmutableDigest(t *testing.T) {
	req, _, _ := fixturePlan("refresh_service_status", "suggested")
	a := req.digest()
	if a != req.digest() {
		t.Fatal("same original digest changed")
	}
	req.AuditCorrelationID = "audit-2"
	if a == req.digest() {
		t.Fatal("different original digest collided")
	}
}

func TestWS504FixtureStoredOutcomeCanonical(t *testing.T) {
	req, a, state := fixturePlan("refresh_service_status", "suggested")
	a.CreatedAt = time.Unix(123, 0).UTC()
	a.UpdatedAt = a.CreatedAt
	out, err := planFixtureLocalAttempt(req, a, state)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeStoredFixtureOutcome(raw, req); err != nil {
		t.Fatal("canonical positive rejected", err)
	}
	for _, tt := range []struct {
		name string
		raw  []byte
	}{
		{"duplicate-key", bytes.Replace(raw, []byte(`"Replayed":false`), []byte(`"Replayed":true,"Replayed":false`), 1)},
		{"missing-top", bytes.Replace(raw, []byte(`"Replayed":false,`), nil, 1)},
		{"null-bool", bytes.Replace(raw, []byte(`"Replayed":false`), []byte(`"Replayed":null`), 1)},
		{"noncanonical-whitespace", append([]byte(" "), raw...)},
		{"missing-state", bytes.Replace(raw, []byte(`,"stale_warning":true`), nil, 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if bytes.Equal(raw, tt.raw) {
				t.Fatal("contrast did not mutate")
			}
			if _, err := decodeStoredFixtureOutcome(tt.raw, req); !errors.Is(err, ErrFixtureAttemptUnknown) {
				t.Fatal("noncanonical accepted")
			}
		})
	}
}
