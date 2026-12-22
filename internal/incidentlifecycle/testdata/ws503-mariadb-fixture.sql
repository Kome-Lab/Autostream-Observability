-- Isolated MariaDB fixture only. Do not install in the product migration
-- chain. Provisioning/identity proof and seeding remain separate approvals.
CREATE TABLE ws503_incident (
  incident_id VARBINARY(64) NOT NULL PRIMARY KEY,
  version BIGINT UNSIGNED NOT NULL CHECK (version > 0),
  snapshot BLOB NOT NULL CHECK (OCTET_LENGTH(snapshot) <= 4096)
) ENGINE=InnoDB;

CREATE TABLE ws503_attempt (
  attempt_id VARBINARY(64) NOT NULL PRIMARY KEY,
  request_body BLOB NOT NULL CHECK (OCTET_LENGTH(request_body) <= 4096),
  outcome BLOB NULL CHECK (outcome IS NULL OR OCTET_LENGTH(outcome) <= 4096)
) ENGINE=InnoDB;

CREATE TABLE ws503_signal (
  incident_id VARBINARY(64) NOT NULL,
  signal_id VARBINARY(64) NOT NULL,
  sequence_no BIGINT UNSIGNED NOT NULL CHECK (sequence_no > 0),
  PRIMARY KEY (incident_id, signal_id),
  UNIQUE KEY ws503_incident_sequence (incident_id, sequence_no),
  CONSTRAINT ws503_signal_incident FOREIGN KEY (incident_id) REFERENCES ws503_incident (incident_id)
) ENGINE=InnoDB;
