package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"time"

	"github.com/example/autostream-observability/internal/store"
)

// This owner is an explicitly injected synthetic-only boundary. It does not
// register a route, migrate the normal database, grant authority, or dispatch.
const fixtureRemediationNamespacePrefix = "as_ws504_fixture_"

var (
	ErrFixtureAttemptConflict = errors.New("fixture remediation attempt conflict")
	ErrFixtureAttemptUnknown  = errors.New("fixture remediation attempt outcome unknown")
	ErrFixtureAttemptRefused  = errors.New("fixture remediation attempt refused")
)

type FixtureLocalAttemptRequest struct {
	AttemptID          string
	ActionID           string
	IncidentID         string
	ActionType         string
	Operation          string // approve or execute; immutable per attempt.
	ExpectedMode       string
	ExpectedStatus     string
	ExpectedRevision   int64
	Fence              int64
	AuditCorrelationID string
}

type FixtureLocalAttemptResult struct {
	Action        store.RemediationAction
	State         LocalTransitionState
	Replayed      bool
	SyntheticOnly bool
}

type FixtureLocalAttemptReadScope struct {
	ActionID   string
	IncidentID string
	AttemptID  string
	Purpose    string
}

type FixtureLocalAttemptReadFact struct {
	Scope          FixtureLocalAttemptReadScope
	FrameRef       string
	SourceRevision int64
	Authorized     bool
}

// The fixture must supply a separate current observation. This interface is
// not a production authority, and is invoked outside any SQL transaction.
type FixtureLocalAttemptReadAuthorizer interface {
	ObserveFixtureReadAuthorization(context.Context, FixtureLocalAttemptReadScope) (FixtureLocalAttemptReadFact, error)
}

type FixtureLocalAttemptOwner struct {
	db             *sql.DB
	namespace      string
	readAuthorizer FixtureLocalAttemptReadAuthorizer
}

func (o *FixtureLocalAttemptOwner) authorizeRead(ctx context.Context, req FixtureLocalAttemptRequest) error {
	scope := FixtureLocalAttemptReadScope{ActionID: req.ActionID, IncidentID: req.IncidentID, AttemptID: req.AttemptID, Purpose: "same_original_attempt"}
	if o.readAuthorizer == nil {
		return ErrFixtureAttemptRefused
	}
	fact, err := o.readAuthorizer.ObserveFixtureReadAuthorization(ctx, scope)
	if err != nil || fact.Scope != scope || !fact.Authorized || fact.SourceRevision < 1 || !boundedIDPattern.MatchString(fact.FrameRef) {
		return ErrFixtureAttemptRefused
	}
	return nil
}

// Explicit opt-in, limited to a disposable fixture schema. The caller must
// additionally establish qualified isolation: namespace alone is not proof.
func NewFixtureLocalAttemptOwner(st store.MariaDBStore, namespace string, readAuthorizer FixtureLocalAttemptReadAuthorizer) (*FixtureLocalAttemptOwner, error) {
	if st.DB == nil || readAuthorizer == nil || !strings.HasPrefix(namespace, fixtureRemediationNamespacePrefix) ||
		len(namespace) <= len(fixtureRemediationNamespacePrefix) || len(namespace) > 64 ||
		!boundedIDPattern.MatchString(namespace) {
		return nil, ErrFixtureAttemptRefused
	}
	return &FixtureLocalAttemptOwner{db: st.DB, namespace: namespace, readAuthorizer: readAuthorizer}, nil
}

func (r FixtureLocalAttemptRequest) validate() error {
	for _, id := range []string{r.AttemptID, r.ActionID, r.IncidentID, r.AuditCorrelationID} {
		if !boundedIDPattern.MatchString(id) {
			return ErrFixtureAttemptRefused
		}
	}
	if r.Operation != "approve" && r.Operation != "execute" {
		return ErrFixtureAttemptRefused
	}
	if r.ExpectedRevision < 1 || r.ExpectedRevision == math.MaxInt64 || r.Fence < 1 ||
		r.ExpectedMode == "" || r.ExpectedStatus == "" || r.ActionType == "" {
		return ErrFixtureAttemptRefused
	}
	// An external application proposal, dangerous or unknown action can never
	// use this boundary, even if a legacy policy would mark a row executable.
	class := ClassifyLegacyAction(r.ActionType)
	if class != LegacyActionLocalTransition && class != LegacyActionHostProposalOnly {
		return ErrFixtureAttemptRefused
	}
	return nil
}

func (r FixtureLocalAttemptRequest) digest() [sha256.Size]byte {
	// Closed scalar fields; encoding/json of this struct is deterministic.
	raw, _ := json.Marshal(r)
	return sha256.Sum256(raw)
}

// No external callbacks. The only new substantive state changes are the
// existing pure local reducer's counters/flag, in the explicit fixture store.
func planFixtureLocalAttempt(req FixtureLocalAttemptRequest, action store.RemediationAction, state LocalTransitionState) (FixtureLocalAttemptResult, error) {
	if err := req.validate(); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	if req.ActionID != action.ID || req.IncidentID != action.IncidentID || req.ActionType != action.Action ||
		req.ExpectedMode != action.Mode || req.ExpectedStatus != action.Status ||
		req.ExpectedRevision != state.Revision || req.Fence <= state.Fence {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
	}
	if state.Revision < 1 || state.Revision == math.MaxInt64 || state.Fence < 0 ||
		state.StatusRefreshRevision < 0 || state.DiagnosticsRevision < 0 {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	next := state
	if req.Operation == "approve" {
		if action.Status != "pending_approval" || NormalizeMode(action.Mode) == ModeDisabled ||
			NormalizeMode(action.Mode) == ModeSuggestOnly || IsDangerous(action.Action) {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
		}
		action = Approve(action)
		if action.Status != "approved" {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
		}
		next.Revision++
		next.Fence = req.Fence
	} else {
		if IsTerminalStatus(action.Status) {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
		}
		action = Execute(action)
		if action.Status != "executed" {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
		}
		switch ClassifyLegacyAction(req.ActionType) {
		case LegacyActionLocalTransition:
			local, ok := LocalActionForLegacyAction(req.ActionType)
			if !ok {
				return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
			}
			if (local == LocalRefreshServiceStatus && state.StatusRefreshRevision == math.MaxInt64) ||
				(local == LocalRerunDiagnostics && state.DiagnosticsRevision == math.MaxInt64) {
				return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
			}
			transition := LocalTransition{ActionID: req.ActionID, ActionType: local, ExpectedRevision: req.ExpectedRevision,
				Fence: req.Fence, IdempotencyKey: req.AttemptID, AuditCorrelationID: req.AuditCorrelationID}
			// Replay is owned by the durable attempt row, not this transient map.
			applied, err := ApplyLocalTransition(state, transition)
			if err != nil || applied.Replayed {
				return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
			}
			next = applied.State
		case LegacyActionHostProposalOnly:
			if action.Result != "recorded_noop" {
				return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
			}
			next.Revision++
			next.Fence = req.Fence
		default:
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
		}
	}
	// No local in-memory dedupe state escapes as durable evidence.
	next.appliedRequests = nil
	return FixtureLocalAttemptResult{Action: action, State: next, SyntheticOnly: true}, nil
}

func (o *FixtureLocalAttemptOwner) checkNamespace(ctx context.Context, tx *sql.Tx) error {
	var name sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&name); err != nil || !name.Valid || name.String != o.namespace {
		return ErrFixtureAttemptRefused
	}
	// Atomic rollback and row locks require all three owner tables to be
	// transactional, including the existing product table.
	rows, err := tx.QueryContext(ctx, `SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=? AND TABLE_NAME IN ('remediation_actions','ws504_fixture_state','ws504_fixture_attempts')`, o.namespace)
	if err != nil {
		return ErrFixtureAttemptRefused
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var table, engine string
		if err = rows.Scan(&table, &engine); err != nil || engine != "InnoDB" || found[table] {
			return ErrFixtureAttemptRefused
		}
		switch table {
		case "remediation_actions", "ws504_fixture_state", "ws504_fixture_attempts":
			found[table] = true
		default:
			return ErrFixtureAttemptRefused
		}
	}
	if rows.Err() != nil || len(found) != 3 {
		return ErrFixtureAttemptRefused
	}
	return nil
}

func readFixtureAttempt(ctx context.Context, tx *sql.Tx, req FixtureLocalAttemptRequest, lock bool) (FixtureLocalAttemptResult, bool, error) {
	var hash, raw []byte
	query := `SELECT request_digest, outcome_json FROM ws504_fixture_attempts WHERE attempt_id=?`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, req.AttemptID).Scan(&hash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return FixtureLocalAttemptResult{}, false, nil
	}
	if err != nil {
		return FixtureLocalAttemptResult{}, false, ErrFixtureAttemptUnknown
	}
	want := req.digest()
	if len(hash) != len(want) || string(hash) != string(want[:]) {
		return FixtureLocalAttemptResult{}, false, ErrFixtureAttemptConflict
	}
	out, err := decodeStoredFixtureOutcome(raw, req)
	if err != nil {
		return FixtureLocalAttemptResult{}, false, err
	}
	out.Replayed = true
	return out, true, nil
}

// The retained result is a historical fixture outcome, not today's action.
// Reject impossible/missing state and unknown fields rather than assert success.
func decodeStoredFixtureOutcome(raw []byte, req FixtureLocalAttemptRequest) (FixtureLocalAttemptResult, error) {
	var out FixtureLocalAttemptResult
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || len(top) != 4 {
		return out, ErrFixtureAttemptUnknown
	}
	for _, key := range []string{"Action", "State", "Replayed", "SyntheticOnly"} {
		if _, ok := top[key]; !ok {
			return out, ErrFixtureAttemptUnknown
		}
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(top["State"], &state); err != nil || len(state) != 5 {
		return out, ErrFixtureAttemptUnknown
	}
	for _, key := range []string{"revision", "fence", "status_refresh_revision", "diagnostics_revision", "stale_warning"} {
		value, ok := state[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return out, ErrFixtureAttemptUnknown
		}
	}
	if bytes.Equal(bytes.TrimSpace(top["Replayed"]), []byte("null")) || bytes.Equal(bytes.TrimSpace(top["SyntheticOnly"]), []byte("null")) {
		return out, ErrFixtureAttemptUnknown
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil || dec.Decode(new(any)) != io.EOF || !out.SyntheticOnly || out.Replayed ||
		out.Action.ID != req.ActionID || out.Action.IncidentID != req.IncidentID || out.Action.Action != req.ActionType ||
		out.Action.Mode != req.ExpectedMode || out.Action.CreatedAt.IsZero() || out.Action.UpdatedAt.IsZero() ||
		out.State.Revision != req.ExpectedRevision+1 || out.State.Fence != req.Fence ||
		out.State.StatusRefreshRevision < 0 || out.State.DiagnosticsRevision < 0 {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	// Outcome bytes are written only by json.Marshal above the durable insert.
	// Exact remarshal rejects duplicate keys, missing fields and alternate forms.
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	if req.Operation == "approve" {
		if out.Action.Status != "approved" || out.Action.ExecutedAt != nil {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
		}
	} else {
		expected := "observability_local_transition_recorded"
		if ClassifyLegacyAction(req.ActionType) == LegacyActionHostProposalOnly {
			expected = "recorded_noop"
		}
		if out.Action.Status != "executed" || out.Action.Result != expected || out.Action.ExecutedAt == nil || out.Action.ExecutedAt.IsZero() {
			return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
		}
	}
	return out, nil
}

// Read a committed immutable result without requiring the current action row.
// An absence stays UNKNOWN to external callers. Apply may proceed to a fresh
// fixture CAS only after rechecking the key under the existing row lock.
func (o *FixtureLocalAttemptOwner) lookupHistorical(ctx context.Context, req FixtureLocalAttemptRequest) (FixtureLocalAttemptResult, bool, error) {
	tx, err := o.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return FixtureLocalAttemptResult{}, false, ErrFixtureAttemptUnknown
	}
	defer tx.Rollback()
	if err = o.checkNamespace(ctx, tx); err != nil {
		return FixtureLocalAttemptResult{}, false, err
	}
	return readFixtureAttempt(ctx, tx, req, false)
}

// Inspect requires the exact original request from an explicitly authorized
// fixture caller. Absence is UNKNOWN, not evidence of no effect.
func (o *FixtureLocalAttemptOwner) Inspect(ctx context.Context, req FixtureLocalAttemptRequest) (FixtureLocalAttemptResult, error) {
	if o == nil || o.db == nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
	}
	if err := req.validate(); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	if err := o.authorizeRead(ctx, req); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	out, found, err := o.lookupHistorical(ctx, req)
	if err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	if !found {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	return out, nil
}

// Apply serializes on the real remediation row then the fixture owner state.
// The fixture must explicitly pre-seed state; the implementation never infers
// a new revision or fence from a missing row. Same Attempt read is no-write.
func (o *FixtureLocalAttemptOwner) Apply(ctx context.Context, req FixtureLocalAttemptRequest) (FixtureLocalAttemptResult, error) {
	if o == nil || o.db == nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptRefused
	}
	if err := req.validate(); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	if err := o.authorizeRead(ctx, req); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	if out, found, err := o.lookupHistorical(ctx, req); err != nil || found {
		return out, err
	}
	tx, err := o.db.BeginTx(ctx, nil)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	defer tx.Rollback()
	if err = o.checkNamespace(ctx, tx); err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	var action store.RemediationAction
	var executed sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id,incident_id,action,mode,status,safe_auto,requires_approval,COALESCE(result,''),created_at,updated_at,executed_at
 FROM remediation_actions WHERE id=? FOR UPDATE`, req.ActionID).Scan(&action.ID, &action.IncidentID, &action.Action, &action.Mode, &action.Status,
		&action.SafeAuto, &action.RequiresApproval, &action.Result, &action.CreatedAt, &action.UpdatedAt, &executed)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	if executed.Valid {
		action.ExecutedAt = &executed.Time
	}
	if action.ID != req.ActionID || action.IncidentID != req.IncidentID || action.Action != req.ActionType {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
	}
	// Serialized by the action row. An immutable attempt, including a previous
	// terminal outcome, is returned before evaluating today's revision/status.
	if out, found, err := readFixtureAttempt(ctx, tx, req, true); err != nil || found {
		return out, err
	}
	var state LocalTransitionState
	err = tx.QueryRowContext(ctx, `SELECT revision,fence,status_refresh_revision,diagnostics_revision,stale_warning
 FROM ws504_fixture_state WHERE action_id=? FOR UPDATE`, req.ActionID).Scan(&state.Revision, &state.Fence, &state.StatusRefreshRevision, &state.DiagnosticsRevision, &state.StaleWarning)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	out, err := planFixtureLocalAttempt(req, action, state)
	if err != nil {
		return FixtureLocalAttemptResult{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE ws504_fixture_state SET revision=?,fence=?,status_refresh_revision=?,diagnostics_revision=?,stale_warning=?
 WHERE action_id=? AND revision=? AND fence=?`, out.State.Revision, out.State.Fence, out.State.StatusRefreshRevision, out.State.DiagnosticsRevision, out.State.StaleWarning, req.ActionID, state.Revision, state.Fence)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
	}
	out.Action.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	if out.Action.ExecutedAt != nil {
		t := out.Action.ExecutedAt.UTC().Truncate(time.Second)
		out.Action.ExecutedAt = &t
	}
	// The owner state CAS above ensures exactly one acceptance even if
	// DATETIME-second precision makes updated_at equal to its previous value.
	result, err = tx.ExecContext(ctx, `UPDATE remediation_actions SET status=?,result=NULLIF(?,''),updated_at=?,executed_at=?
 WHERE id=? AND incident_id=? AND action=? AND mode=? AND status=? AND updated_at=?`, out.Action.Status, out.Action.Result, out.Action.UpdatedAt, out.Action.ExecutedAt,
		action.ID, action.IncidentID, action.Action, action.Mode, action.Status, action.UpdatedAt)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptConflict
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	digest := req.digest()
	// Global attempt uniqueness also rejects a concurrent cross-action use;
	// duplicate-key/other write error rolls back every local change.
	if _, err = tx.ExecContext(ctx, `INSERT INTO ws504_fixture_attempts (attempt_id,action_id,request_digest,outcome_json) VALUES (?,?,?,?)`, req.AttemptID, req.ActionID, digest[:], raw); err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	if err = tx.Commit(); err != nil {
		return FixtureLocalAttemptResult{}, ErrFixtureAttemptUnknown
	}
	return out, nil
}
