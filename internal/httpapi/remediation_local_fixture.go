package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/example/autostream-observability/internal/remediation"
)

// No public route/header or normal startup constructor creates this context.
// It is explicitly injected by the isolated fixture harness only.
type fixtureLocalAttemptKey struct{}
type fixtureLocalAttemptPort interface {
	Apply(context.Context, remediation.FixtureLocalAttemptRequest) (remediation.FixtureLocalAttemptResult, error)
}
type fixtureLocalAttemptContext struct {
	owner   fixtureLocalAttemptPort
	request remediation.FixtureLocalAttemptRequest
}

func withFixtureLocalAttempt(ctx context.Context, owner fixtureLocalAttemptPort, request remediation.FixtureLocalAttemptRequest) context.Context {
	return context.WithValue(ctx, fixtureLocalAttemptKey{}, fixtureLocalAttemptContext{owner: owner, request: request})
}

// Called only after the original route authorization. Once selected, refusal,
// conflict or unknown must not fall back to legacy dispatch or notification.
func (s *Server) dispatchFixtureLocalAttempt(w http.ResponseWriter, r *http.Request, operation string) bool {
	entry, ok := r.Context().Value(fixtureLocalAttemptKey{}).(fixtureLocalAttemptContext)
	if !ok {
		return false
	}
	if entry.owner == nil || entry.request.ActionID != r.PathValue("id") || entry.request.Operation != operation {
		writeJSON(w, http.StatusForbidden, map[string]string{"code": "fixture_remediation_attempt_refused", "qualification": "NOT_QUALIFIED"})
		return true
	}
	result, err := entry.owner.Apply(r.Context(), entry.request)
	if err == nil && result.SyntheticOnly {
		writeJSON(w, http.StatusOK, result)
		return true
	}
	status := http.StatusServiceUnavailable
	code := "fixture_remediation_attempt_unknown"
	if errors.Is(err, remediation.ErrFixtureAttemptConflict) {
		status = http.StatusConflict
		code = "fixture_remediation_attempt_conflict"
	}
	if errors.Is(err, remediation.ErrFixtureAttemptRefused) {
		status = http.StatusForbidden
		code = "fixture_remediation_attempt_refused"
	}
	writeJSON(w, status, map[string]string{"code": code, "qualification": "NOT_QUALIFIED"})
	return true
}
