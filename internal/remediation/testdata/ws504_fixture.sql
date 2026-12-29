-- Disposable fixture only; never add to normal migrations.
CREATE TABLE ws504_fixture_state (
  action_id VARBINARY(64) PRIMARY KEY,
  revision BIGINT NOT NULL,
  fence BIGINT NOT NULL,
  status_refresh_revision BIGINT NOT NULL,
  diagnostics_revision BIGINT NOT NULL,
  stale_warning BOOLEAN NOT NULL
) ENGINE=InnoDB;
CREATE TABLE ws504_fixture_attempts (
  attempt_id VARBINARY(128) PRIMARY KEY,
  action_id VARBINARY(64) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  outcome_json BLOB NOT NULL
) ENGINE=InnoDB;
