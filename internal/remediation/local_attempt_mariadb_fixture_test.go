//go:build ws504_mariadb_fixture

package remediation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/autostream-observability/internal/store"
	"github.com/go-sql-driver/mysql"
)

type ws504ReadFixture struct{ denied bool }

func (a ws504ReadFixture) ObserveFixtureReadAuthorization(_ context.Context, s FixtureLocalAttemptReadScope) (FixtureLocalAttemptReadFact, error) {
	return FixtureLocalAttemptReadFact{Scope: s, FrameRef: "ws504-fixture-current-frame", SourceRevision: 1, Authorized: !a.denied}, nil
}

// Only run when an independently qualified disposable MariaDB has been
// supplied, with existing schema + testdata/ws504_fixture.sql preloaded.
func ws504DB(t *testing.T) (*sql.DB, string, string, *FixtureLocalAttemptOwner) {
	t.Helper()
	dsn := os.Getenv("AS_WS504_FIXTURE_DSN")
	ns := os.Getenv("AS_WS504_FIXTURE_NAMESPACE")
	if dsn == "" || ns == "" {
		t.Skip("qualified dedicated WS504 fixture not supplied")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil || cfg.DBName != ns || !strings.HasPrefix(ns, fixtureRemediationNamespacePrefix) || !cfg.ParseTime {
		t.Fatal("invalid disposable fixture configuration")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal("open failed")
	}
	t.Cleanup(func() { _ = db.Close() })
	owner, err := NewFixtureLocalAttemptOwner(store.MariaDBStore{DB: db}, ns, ws504ReadFixture{})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal("fixture unavailable")
	}
	if err = owner.checkNamespace(t.Context(), tx); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	tx.Rollback()
	return db, dsn, ns, owner
}

func ws504Seed(t *testing.T, db *sql.DB, kind, mode, status string, safe, approval bool) FixtureLocalAttemptRequest {
	t.Helper()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	id := "ws504-" + suffix
	action, err := (store.MariaDBStore{DB: db}).CreateRemediationAction(t.Context(), store.RemediationAction{ID: id, IncidentID: "inc-" + suffix,
		Action: kind, Mode: mode, Status: status, SafeAuto: safe, RequiresApproval: approval})
	if err != nil {
		t.Fatal("fixture create failed")
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM ws504_fixture_attempts WHERE action_id=?", id); err != nil {
			t.Error("fixture attempt cleanup failed")
		}
		if _, err := db.Exec("DELETE FROM ws504_fixture_state WHERE action_id=?", id); err != nil {
			t.Error("fixture state cleanup failed")
		}
		if _, err := db.Exec("DELETE FROM remediation_actions WHERE id=?", id); err != nil {
			t.Error("fixture action cleanup failed")
		}
	})
	if _, err = db.ExecContext(t.Context(), "INSERT INTO ws504_fixture_state(action_id,revision,fence,status_refresh_revision,diagnostics_revision,stale_warning) VALUES(?,1,1,0,0,TRUE)", id); err != nil {
		t.Fatal("seed failed")
	}
	return FixtureLocalAttemptRequest{AttemptID: "ws504-attempt-" + suffix, ActionID: id, IncidentID: action.IncidentID, ActionType: kind, Operation: "execute",
		ExpectedMode: mode, ExpectedStatus: status, ExpectedRevision: 1, Fence: 2, AuditCorrelationID: "audit-" + suffix}
}

func ws504State(t *testing.T, db *sql.DB, actionID string, wantCount, wantRevision, wantRefresh, wantDiagnostics int, wantStale bool) {
	t.Helper()
	var count, revision, refresh, diag int
	var stale bool
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM ws504_fixture_attempts WHERE action_id=?", actionID).Scan(&count); err != nil {
		t.Fatal("inspect count failed")
	}
	if err := db.QueryRowContext(t.Context(), "SELECT revision,status_refresh_revision,diagnostics_revision,stale_warning FROM ws504_fixture_state WHERE action_id=?", actionID).Scan(&revision, &refresh, &diag, &stale); err != nil {
		t.Fatal("inspect state failed")
	}
	if count != wantCount || revision != wantRevision || refresh != wantRefresh || diag != wantDiagnostics || stale != wantStale {
		t.Fatal("fixture state mismatch")
	}
}

func TestWS504FixtureMariaDBThreeLocalAndNoop(t *testing.T) {
	db, _, _, owner := ws504DB(t)
	for _, tt := range []struct {
		action, mode, status string
		safe, approval       bool
		refresh, diag        int
		stale                bool
		result               string
	}{
		{"refresh_service_status", ModeSafeAuto, "suggested", true, false, 1, 0, true, "observability_local_transition_recorded"},
		{"rerun_diagnostics", ModeSafeAuto, "suggested", true, false, 0, 1, true, "observability_local_transition_recorded"},
		{"clear_stale_warning", ModeSafeAuto, "suggested", true, false, 0, 0, false, "observability_local_transition_recorded"},
		{"restart_worker", ModeManualApproval, "approved", false, true, 0, 0, true, "recorded_noop"},
	} {
		t.Run(tt.action, func(t *testing.T) {
			req := ws504Seed(t, db, tt.action, tt.mode, tt.status, tt.safe, tt.approval)
			out, err := owner.Apply(t.Context(), req)
			if err != nil || out.Replayed || out.Action.Result != tt.result || out.Action.Status != "executed" || !out.SyntheticOnly {
				t.Fatalf("apply failed: %v", err)
			}
			ws504State(t, db, req.ActionID, 1, 2, tt.refresh, tt.diag, tt.stale)
			var status, result string
			var executed sql.NullTime
			if err := db.QueryRowContext(t.Context(), "SELECT status,COALESCE(result,''),executed_at FROM remediation_actions WHERE id=?", req.ActionID).Scan(&status, &result, &executed); err != nil || status != "executed" || result != tt.result || !executed.Valid {
				t.Fatal("current action readback mismatch")
			}
			var fence int64
			if err := db.QueryRowContext(t.Context(), "SELECT fence FROM ws504_fixture_state WHERE action_id=?", req.ActionID).Scan(&fence); err != nil || fence != req.Fence {
				t.Fatal("fence readback mismatch")
			}
			var raw []byte
			if err := db.QueryRowContext(t.Context(), "SELECT outcome_json FROM ws504_fixture_attempts WHERE attempt_id=?", req.AttemptID).Scan(&raw); err != nil {
				t.Fatal("receipt readback missing")
			}
			receipt, err := decodeStoredFixtureOutcome(raw, req)
			if err != nil || receipt.State.Revision != out.State.Revision || receipt.State.Fence != out.State.Fence || receipt.State.StatusRefreshRevision != out.State.StatusRefreshRevision || receipt.State.DiagnosticsRevision != out.State.DiagnosticsRevision || receipt.State.StaleWarning != out.State.StaleWarning || receipt.Action.Result != result || receipt.Action.Status != status {
				t.Fatal("receipt/action/state mismatch")
			}
			again, err := owner.Apply(t.Context(), req)
			if err != nil || !again.Replayed {
				t.Fatal("same attempt not replayed")
			}
			ws504State(t, db, req.ActionID, 1, 2, tt.refresh, tt.diag, tt.stale)
		})
	}
}

// Hold fixture-state lock so the first Apply must pause after its real action
// row lock. An independent NOWAIT observer verifies that action lock before
// releasing the barrier and allowing the two contenders to finish.
func TestWS504FixtureMariaDBConcurrentAttemptInspect(t *testing.T) {
	db, _, _, owner := ws504DB(t)
	req := ws504Seed(t, db, "refresh_service_status", ModeSafeAuto, "suggested", true, false)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("barrier unavailable")
	}
	defer blocker.Rollback()
	var id string
	if err = blocker.QueryRowContext(ctx, "SELECT action_id FROM ws504_fixture_state WHERE action_id=? FOR UPDATE", req.ActionID).Scan(&id); err != nil || id != req.ActionID {
		t.Fatal("barrier lock failed")
	}
	outcomes := make(chan FixtureLocalAttemptResult, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	entered := make(chan struct{}, 2)
	launch := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			entered <- struct{}{}
			out, e := owner.Apply(ctx, req)
			outcomes <- out
			errs <- e
		}()
	}
	launch()
	<-entered
	observed := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		observer, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal("observer unavailable")
		}
		var got string
		e = observer.QueryRowContext(ctx, "SELECT id FROM remediation_actions WHERE id=? FOR UPDATE NOWAIT", req.ActionID).Scan(&got)
		observer.Rollback()
		var mysqlErr *mysql.MySQLError
		if errors.As(e, &mysqlErr) && mysqlErr.Number == 1205 {
			observed = true
			break
		}
		if e != nil {
			t.Fatalf("unexpected observer error code")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !observed {
		t.Fatal("first action-row lock was not independently observed")
	}
	launch()
	<-entered
	// Both callers entered; physical second DB waiter remains unproven until qualified runtime observation.
	blocker.Rollback()
	wg.Wait()
	close(outcomes)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("apply failed: %v", e)
		}
	}
	writes, replays := 0, 0
	for out := range outcomes {
		if out.State.Revision != 2 || out.State.StatusRefreshRevision != 1 {
			t.Fatal("bad durable result")
		}
		if out.Replayed {
			replays++
		} else {
			writes++
		}
	}
	if writes != 1 || replays != 1 {
		t.Fatalf("writes=%d replays=%d", writes, replays)
	}
	ws504State(t, db, req.ActionID, 1, 2, 1, 0, true)
}

func TestWS504FixtureMariaDBDroppedResponseAndConflict(t *testing.T) {
	db, dsn, ns, owner := ws504DB(t)
	req := ws504Seed(t, db, "refresh_service_status", ModeSafeAuto, "suggested", true, false)
	// Synthetic dropped response: successful DB Apply result is discarded by
	// the fixture transport. The observer knows commit happened; the simulated
	// caller only receives UNKNOWN. Not an actual network or DB COMMIT ACK fault.
	dropped := func() error {
		if _, err := owner.Apply(t.Context(), req); err != nil {
			t.Fatal("fixture precondition failed")
		}
		return ErrFixtureAttemptUnknown
	}
	if !errors.Is(dropped(), ErrFixtureAttemptUnknown) {
		t.Fatal("drop not observed")
	}
	reopened, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal("reopen failed")
	}
	defer reopened.Close()
	reader, err := NewFixtureLocalAttemptOwner(store.MariaDBStore{DB: reopened}, ns, ws504ReadFixture{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := reader.Inspect(t.Context(), req)
	if err != nil || !out.Replayed || out.State.StatusRefreshRevision != 1 {
		t.Fatalf("inspect: %v", err)
	}
	wrong := req
	wrong.AuditCorrelationID = "other-audit"
	if _, err := reader.Inspect(t.Context(), wrong); !errors.Is(err, ErrFixtureAttemptConflict) {
		t.Fatal("wrong tuple not rejected")
	}
	other := ws504Seed(t, db, "rerun_diagnostics", ModeSafeAuto, "suggested", true, false)
	other.AttemptID = req.AttemptID
	if _, err := owner.Apply(t.Context(), other); !errors.Is(err, ErrFixtureAttemptConflict) {
		t.Fatal("cross-action/incident attempt collision not rejected")
	}
	ws504State(t, db, other.ActionID, 0, 1, 0, 0, true)
	absent := req
	absent.AttemptID = "absent-" + req.AttemptID
	if _, err := reader.Inspect(t.Context(), absent); !errors.Is(err, ErrFixtureAttemptUnknown) {
		t.Fatal("absence was not unknown")
	}
	stale := req
	stale.AttemptID = "stale-" + req.AttemptID
	if _, err := owner.Apply(t.Context(), stale); !errors.Is(err, ErrFixtureAttemptConflict) {
		t.Fatal("stale attempt was not rejected")
	}
	denied, err := NewFixtureLocalAttemptOwner(store.MariaDBStore{DB: reopened}, ns, ws504ReadFixture{denied: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := denied.Inspect(t.Context(), req); !errors.Is(err, ErrFixtureAttemptRefused) {
		t.Fatal("denied inspection not rejected")
	}
	ws504State(t, db, req.ActionID, 1, 2, 1, 0, true)
	// Historical receipt is independent of today's live action row.
	if _, err := db.ExecContext(t.Context(), "DELETE FROM remediation_actions WHERE id=?", req.ActionID); err != nil {
		t.Fatal("remove fixture action failed")
	}
	replay, err := reader.Apply(t.Context(), req)
	if err != nil || !replay.Replayed || replay.State.StatusRefreshRevision != 1 {
		t.Fatalf("historical replay after action removal: %v", err)
	}
}
