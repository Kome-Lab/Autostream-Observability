// Package incidentlifecycle contains the versioned Observability incident write
// boundary. Existing HTTP, notification and remediation paths do not use it.
package incidentlifecycle

import (
	"errors"
	"regexp"
)

var (
	ErrInvalid    = errors.New("invalid incident change")
	ErrUnknown    = errors.New("incident outcome unknown; inspect the original attempt")
	ErrLookupOnly = errors.New("incident attempt already reserved; inspect only")
	ErrMismatch   = errors.New("incident attempt identity mismatch")
)

var evidenceID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

type Origin struct {
	SourceID   string
	RunID      string
	Generation uint64
}

type Signal struct {
	ID       string
	Sequence uint64
}

type State string

const (
	Open          State = "open"
	Acknowledged  State = "acknowledged"
	Investigating State = "investigating"
	Mitigated     State = "mitigated"
	Resolved      State = "resolved"
	Ignored       State = "ignored"
)

type Diagnostic string

const (
	DiagnosticNone         Diagnostic = ""
	DiagnosticObserved     Diagnostic = "observed"
	DiagnosticInconclusive Diagnostic = "inconclusive"
)

type Snapshot struct {
	ID        string
	Origin    Origin
	Version   uint64
	OpenedBy  Signal
	Current   Signal
	State     State
	Diagnosis Diagnostic
}

type Operation string

const (
	Reevaluate       Operation = "reevaluate"
	Acknowledge      Operation = "acknowledge"
	Resolve          Operation = "resolve"
	RecordDiagnostic Operation = "record_diagnostic"
)

// Change is metadata from a separately admitted origin, not an access grant.
// Existing legacy signals lack the evidence to construct this value safely.
type Change struct {
	AttemptID       string
	IncidentID      string
	Origin          Origin
	ExpectedVersion uint64
	ExpectedSignal  Signal
	Operation       Operation
	Incoming        Signal
	Diagnosis       Diagnostic
}

type Outcome string

const (
	Committed Outcome = "committed"
	NoChange  Outcome = "no_change"
	Rejected  Outcome = "rejected"
)

type Receipt struct {
	AttemptID     string
	IncidentID    string
	Operation     Operation
	Outcome       Outcome
	Reason        string
	BeforeVersion uint64
	AfterVersion  uint64
}

func (s Signal) valid() bool { return evidenceID.MatchString(s.ID) && s.Sequence != 0 }
func (o Origin) valid() bool {
	return evidenceID.MatchString(o.SourceID) && evidenceID.MatchString(o.RunID) && o.Generation != 0
}
func (s Snapshot) valid() bool {
	if !evidenceID.MatchString(s.ID) || !s.Origin.valid() || s.Version == 0 ||
		!s.OpenedBy.valid() || !s.Current.valid() || s.OpenedBy.Sequence > s.Current.Sequence {
		return false
	}
	switch s.State {
	case Open, Acknowledged, Investigating, Mitigated, Resolved, Ignored:
	default:
		return false
	}
	return s.Diagnosis == DiagnosticNone || s.Diagnosis == DiagnosticObserved || s.Diagnosis == DiagnosticInconclusive
}
func (c Change) valid() bool {
	if !evidenceID.MatchString(c.AttemptID) || !evidenceID.MatchString(c.IncidentID) ||
		!c.Origin.valid() || c.ExpectedVersion == 0 || !c.ExpectedSignal.valid() {
		return false
	}
	switch c.Operation {
	case Reevaluate:
		return c.Incoming.valid() && c.Diagnosis == DiagnosticNone
	case Acknowledge, Resolve:
		return c.Incoming == (Signal{}) && c.Diagnosis == DiagnosticNone
	case RecordDiagnostic:
		return c.Incoming == (Signal{}) && (c.Diagnosis == DiagnosticObserved || c.Diagnosis == DiagnosticInconclusive)
	default:
		return false
	}
}

func receipt(c Change, outcome Outcome, reason string, before, after uint64) Receipt {
	return Receipt{c.AttemptID, c.IncidentID, c.Operation, outcome, reason, before, after}
}

// decide never produces a new Incident, changes origin, or reopens a terminal
// Incident. Prior signal lookup belongs to the same locked store transaction.
func decide(s Snapshot, c Change, prior *Signal) (Snapshot, Receipt) {
	stay := func(outcome Outcome, reason string) (Snapshot, Receipt) {
		return s, receipt(c, outcome, reason, s.Version, s.Version)
	}
	if s.ID != c.IncidentID || s.Origin != c.Origin {
		return stay(Rejected, "origin_changed")
	}
	// Do not rely on the lineage table to protect the two Signal IDs already
	// named by the incident itself. Inconsistent history is never accepted.
	if c.Operation == Reevaluate {
		for _, known := range []Signal{s.OpenedBy, s.Current} {
			if known.ID != c.Incoming.ID {
				continue
			}
			if prior != nil && *prior != known {
				return stay(Rejected, "signal_identity_conflict")
			}
			if known == c.Incoming {
				return stay(NoChange, "duplicate_signal")
			}
			return stay(Rejected, "signal_identity_conflict")
		}
	}
	if c.Operation == Reevaluate && prior != nil {
		if *prior == c.Incoming {
			return stay(NoChange, "duplicate_signal")
		}
		return stay(Rejected, "signal_identity_conflict")
	}
	if s.Version != c.ExpectedVersion || s.Current != c.ExpectedSignal {
		return stay(Rejected, "version_or_signal_changed")
	}
	if s.State == Resolved || s.State == Ignored {
		return stay(Rejected, "terminal_incident")
	}
	if s.Version == ^uint64(0) {
		return stay(Rejected, "version_limit")
	}
	next := s
	switch c.Operation {
	case Reevaluate:
		if c.Incoming.Sequence <= s.Current.Sequence {
			return stay(Rejected, "stale_signal")
		}
		next.Current = c.Incoming
		next.Diagnosis = DiagnosticNone
	case Acknowledge:
		if s.State == Acknowledged {
			return stay(NoChange, "already_acknowledged")
		}
		if s.State != Open {
			return stay(Rejected, "invalid_transition")
		}
		next.State = Acknowledged
	case Resolve:
		next.State = Resolved
	case RecordDiagnostic:
		next.Diagnosis = c.Diagnosis
	}
	next.Version++
	return next, receipt(c, Committed, "updated", s.Version, next.Version)
}
