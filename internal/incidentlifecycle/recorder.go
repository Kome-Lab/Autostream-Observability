package incidentlifecycle

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
)

// The package does not issue operator or source authority. Only the future
// owner-owned internal caller may present a newly admitted attempt. Reloaded
// or uncertain attempts must be inspected rather than admitted again.
type NewAttempt struct {
	change Change
	used   *atomic.Bool
}

func newAttemptFromOwner(c Change) (*NewAttempt, error) {
	if !c.valid() {
		return nil, ErrInvalid
	}
	return &NewAttempt{change: c, used: &atomic.Bool{}}, nil
}

type attemptLedger interface {
	reserve(context.Context, Change) (bool, error)
	applyReserved(context.Context, Change) (Receipt, error)
	lookup(context.Context, Change) (Receipt, error)
}

type Recorder struct{ ledger attemptLedger }

const ledgerTimeout = 5 * time.Second

// NewSQLRecorder accepts an already qualified Store connection. It neither
// dials nor provisions anything. No production startup or route calls it.
func NewSQLRecorder(db *sql.DB) (*Recorder, error) {
	if db == nil {
		return nil, ErrInvalid
	}
	return &Recorder{ledger: sqlLedger{db}}, nil
}

func (r *Recorder) ApplyNew(ctx context.Context, a *NewAttempt) (Receipt, error) {
	if r == nil || r.ledger == nil || a == nil || a.used == nil || !a.change.valid() {
		return Receipt{}, ErrInvalid
	}
	if !a.used.CompareAndSwap(false, true) {
		return Receipt{}, ErrLookupOnly
	}
	ctx, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	created, err := r.ledger.reserve(ctx, a.change)
	if err != nil {
		return Receipt{}, ErrUnknown
	}
	if !created {
		return Receipt{}, ErrLookupOnly
	}
	out, err := r.ledger.applyReserved(ctx, a.change)
	if err != nil || !validReceipt(a.change, out) {
		return Receipt{}, ErrUnknown
	}
	return out, nil
}

func (r *Recorder) Inspect(ctx context.Context, c Change) (Receipt, error) {
	if r == nil || r.ledger == nil || !c.valid() {
		return Receipt{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	out, err := r.ledger.lookup(ctx, c)
	if err != nil {
		return Receipt{}, err
	}
	if !validReceipt(c, out) {
		return Receipt{}, ErrUnknown
	}
	return out, nil
}

func validReceipt(c Change, r Receipt) bool {
	if r.AttemptID != c.AttemptID || r.IncidentID != c.IncidentID || r.Operation != c.Operation {
		return false
	}
	switch r.Outcome {
	case Committed:
		return r.Reason == "updated" && r.BeforeVersion == c.ExpectedVersion && r.AfterVersion > r.BeforeVersion && r.AfterVersion-r.BeforeVersion == 1
	case NoChange:
		return r.BeforeVersion != 0 && r.BeforeVersion == r.AfterVersion &&
			(r.Reason == "duplicate_signal" && c.Operation == Reevaluate || r.Reason == "already_acknowledged" && c.Operation == Acknowledge)
	case Rejected:
		if r.BeforeVersion != r.AfterVersion {
			return false
		}
		if r.BeforeVersion == 0 {
			return r.Reason == "incident_unavailable"
		}
		switch r.Reason {
		case "origin_changed", "signal_identity_conflict", "version_or_signal_changed", "terminal_incident", "version_limit", "stale_signal", "invalid_transition":
			return true
		}
	}
	return false
}

type sqlLedger struct{ db *sql.DB }

func encode(v any) []byte {
	// All journal types contain only scalars and structs of scalars.
	b, _ := json.Marshal(v)
	return b
}

func (s sqlLedger) reserve(ctx context.Context, c Change) (bool, error) {
	_, err := s.db.ExecContext(ctx, "INSERT INTO ws503_attempt (attempt_id, request_body) VALUES (?, ?)", c.AttemptID, encode(c))
	var duplicate *mysql.MySQLError
	if errors.As(err, &duplicate) && duplicate.Number == 1062 {
		return false, nil
	}
	return err == nil, err
}

func (s sqlLedger) lookup(ctx context.Context, c Change) (Receipt, error) {
	var request []byte
	var outcome sql.NullString
	err := s.db.QueryRowContext(ctx, "SELECT request_body, outcome FROM ws503_attempt WHERE attempt_id = ?", c.AttemptID).Scan(&request, &outcome)
	if err != nil {
		return Receipt{}, ErrUnknown
	}
	if !bytes.Equal(request, encode(c)) {
		return Receipt{}, ErrMismatch
	}
	var r Receipt
	if !outcome.Valid || len(outcome.String) > 4096 || json.Unmarshal([]byte(outcome.String), &r) != nil {
		return Receipt{}, ErrUnknown
	}
	return r, nil
}

func exactlyOne(res sql.Result, err error) bool {
	if err != nil {
		return false
	}
	rows, err := res.RowsAffected()
	return err == nil && rows == 1
}

func (s sqlLedger) applyReserved(ctx context.Context, c Change) (Receipt, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, ErrUnknown
	}
	defer tx.Rollback()
	// The incident row serializes all qualified workers. The attempt row was
	// separately reserved before entry, and this transaction commits the
	// conditional update, any signal lineage, and the ordinary receipt together.
	var version uint64
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT version, snapshot FROM ws503_incident WHERE incident_id = ? FOR UPDATE", c.IncidentID).Scan(&version, &raw)
	var outcome Receipt
	if errors.Is(err, sql.ErrNoRows) {
		outcome = receipt(c, Rejected, "incident_unavailable", 0, 0)
	} else {
		var current Snapshot
		if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &current) != nil ||
			!current.valid() || current.ID != c.IncidentID || current.Version != version {
			return Receipt{}, ErrUnknown
		}
		var prior *Signal
		if c.Operation == Reevaluate {
			var sequence uint64
			err := tx.QueryRowContext(ctx, "SELECT sequence_no FROM ws503_signal WHERE incident_id=? AND signal_id=? FOR UPDATE", c.IncidentID, c.Incoming.ID).Scan(&sequence)
			if err == nil {
				prior = &Signal{ID: c.Incoming.ID, Sequence: sequence}
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return Receipt{}, ErrUnknown
			}
		}
		next, result := decide(current, c, prior)
		if result.Outcome == Committed {
			if !exactlyOne(tx.ExecContext(ctx, "UPDATE ws503_incident SET version=?, snapshot=? WHERE incident_id=? AND version=?", next.Version, encode(next), c.IncidentID, version)) {
				return Receipt{}, ErrUnknown
			}
			if c.Operation == Reevaluate && !exactlyOne(tx.ExecContext(ctx, "INSERT INTO ws503_signal (incident_id,signal_id,sequence_no) VALUES (?,?,?)", c.IncidentID, c.Incoming.ID, c.Incoming.Sequence)) {
				return Receipt{}, ErrUnknown
			}
		}
		outcome = result
	}
	if !validReceipt(c, outcome) ||
		!exactlyOne(tx.ExecContext(ctx, "UPDATE ws503_attempt SET outcome=? WHERE attempt_id=? AND request_body=? AND outcome IS NULL", encode(outcome), c.AttemptID, encode(c))) {
		return Receipt{}, ErrUnknown
	}
	if err := tx.Commit(); err != nil {
		return Receipt{}, ErrUnknown
	}
	return outcome, nil
}
