package notifications

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	lc "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/go-sql-driver/mysql"
)

const (
	ChannelTestFixtureEffectID   lc.ID = "ws5-02-effect-fixture-1"
	channelTestFixtureContentRef lc.ID = "ws5-02-content-fixture-1"
	channelTestFixtureChannelID  lc.ID = "channel-fixture-1"
	channelTestFixtureAttemptID  lc.ID = "attempt-fixture-1"
	channelTestFixtureOwnerID    lc.ID = "notification-owner"
	channelTestFixtureMaxJSON          = 48 << 10
	channelTestFixtureTimeout          = 3 * time.Second
)

func IsChannelTestFixtureEffect(r lc.Record) bool {
	return r.Effect != nil && r.Effect.EffectID == ChannelTestFixtureEffectID &&
		r.Effect.ContentRef.Ref == channelTestFixtureContentRef &&
		r.Effect.Target.ResourceID == channelTestFixtureChannelID &&
		r.Effect.Target.OwnerID == channelTestFixtureOwnerID &&
		r.Header.Correlation.AttemptID == channelTestFixtureAttemptID
}

// MariaDBChannelTestFixtureJournal is deliberately not a product startup store.
// Its caller must supply an already isolated disposable fixture connection.
// Schema and account markers identify the fixture; they do not enforce network
// isolation or qualify a live database. No method opens a new connection pool.
type MariaDBChannelTestFixtureJournal struct {
	db      *sql.DB
	request []byte
}

var _ EffectJournal = (*MariaDBChannelTestFixtureJournal)(nil)

func NewMariaDBChannelTestFixtureJournal(ctx context.Context, db *sql.DB, nonce string, profile lc.ComparisonProfile, frozen lc.Record) (*MariaDBChannelTestFixtureJournal, error) {
	if db == nil || len(nonce) != 32 || !IsChannelTestFixtureEffect(frozen) ||
		lc.ValidateRecord(frozen, profile).Kind != lc.StructurallyCoherent {
		return nil, ErrEffectUnqualified
	}
	decoded, err := hex.DecodeString(nonce)
	if err != nil || hex.EncodeToString(decoded) != nonce {
		return nil, ErrEffectUnqualified
	}
	request, err := json.Marshal(frozen)
	if err != nil || len(request) > channelTestFixtureMaxJSON {
		return nil, ErrEffectUnqualified
	}
	ctx, cancel := context.WithTimeout(ctx, channelTestFixtureTimeout)
	defer cancel()
	var database, account, marker string
	err = db.QueryRowContext(ctx, "SELECT DATABASE(), CURRENT_USER(), nonce FROM ws5_02_fixture_marker WHERE singleton = 1").Scan(&database, &account, &marker)
	if err != nil || database != "autostream_ws5_02_fixture" || account != "ws5_02_test@localhost" || marker != nonce {
		return nil, ErrEffectUnqualified
	}
	return &MariaDBChannelTestFixtureJournal{db: db, request: request}, nil
}

func (j *MariaDBChannelTestFixtureJournal) matches(r lc.Record) bool {
	if !IsChannelTestFixtureEffect(r) {
		return false
	}
	b, err := json.Marshal(r)
	return err == nil && bytes.Equal(j.request, b)
}

func (j *MariaDBChannelTestFixtureJournal) BeginAttempt(ctx context.Context, r lc.Record) (bool, error) {
	if !j.matches(r) {
		return false, ErrEffectConflict
	}
	ctx, cancel := context.WithTimeout(ctx, channelTestFixtureTimeout)
	defer cancel()
	// With one non-null primary key and no other unique keys, a duplicate means
	// the original attempt owns this slot. Never overwrite or resume that slot.
	_, err := j.db.ExecContext(ctx, "INSERT INTO ws5_02_effect_journal (effect_id) VALUES (?)", []byte(r.Effect.EffectID))
	var duplicate *mysql.MySQLError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &duplicate) && duplicate.Number == 1062:
		return false, nil
	default:
		return false, ErrEffectCommitUnknown
	}
}

func (j *MariaDBChannelTestFixtureJournal) decode(data sql.NullString) (StoredEffect, bool, error) {
	// A reservation with no snapshot is not absence or permission to send.
	if !data.Valid {
		return StoredEffect{}, false, nil
	}
	var entry StoredEffect
	if len(data.String) > channelTestFixtureMaxJSON {
		return StoredEffect{}, false, ErrEffectCommitUnknown
	}
	d := json.NewDecoder(bytes.NewReader([]byte(data.String)))
	d.DisallowUnknownFields()
	if err := d.Decode(&entry); err != nil || !j.matches(entry.Request) {
		return StoredEffect{}, false, ErrEffectCommitUnknown
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return StoredEffect{}, false, ErrEffectCommitUnknown
	}
	return entry, true, nil
}

func (j *MariaDBChannelTestFixtureJournal) Read(ctx context.Context, id lc.ID) (StoredEffect, bool, error) {
	if id != ChannelTestFixtureEffectID {
		return StoredEffect{}, false, ErrEffectConflict
	}
	ctx, cancel := context.WithTimeout(ctx, channelTestFixtureTimeout)
	defer cancel()
	var data sql.NullString
	err := j.db.QueryRowContext(ctx, "SELECT snapshot FROM ws5_02_effect_journal WHERE effect_id = ?", []byte(id)).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredEffect{}, false, nil
	}
	if err != nil {
		return StoredEffect{}, false, ErrEffectCommitUnknown
	}
	return j.decode(data)
}

func (j *MariaDBChannelTestFixtureJournal) Update(ctx context.Context, id lc.ID, fn func(*StoredEffect) (StoredEffect, error)) (StoredEffect, error) {
	if id != ChannelTestFixtureEffectID {
		return StoredEffect{}, ErrEffectConflict
	}
	ctx, cancel := context.WithTimeout(ctx, channelTestFixtureTimeout)
	defer cancel()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	defer tx.Rollback()
	var data sql.NullString
	err = tx.QueryRowContext(ctx, "SELECT snapshot FROM ws5_02_effect_journal WHERE effect_id = ? FOR UPDATE", []byte(id)).Scan(&data)
	if err != nil {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	old, found, err := j.decode(data)
	if err != nil {
		return StoredEffect{}, err
	}
	var previous *StoredEffect
	if found {
		previous = &old
	}
	next, err := fn(previous)
	if err != nil {
		return StoredEffect{}, err
	}
	if !j.matches(next.Request) {
		return StoredEffect{}, ErrEffectConflict
	}
	// The dispatcher reduces and compares revisions while this row is locked.
	// Only typed, frozen fixture metadata leaves the reducer for persistence.
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > channelTestFixtureMaxJSON {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	res, err := tx.ExecContext(ctx, "UPDATE ws5_02_effect_journal SET snapshot = ? WHERE effect_id = ?", encoded, []byte(id))
	if err != nil {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	if err := tx.Commit(); err != nil {
		return StoredEffect{}, ErrEffectCommitUnknown
	}
	return next, nil
}
