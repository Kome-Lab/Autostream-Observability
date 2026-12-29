-- Provision only in a separately approved disposable MariaDB instance.
-- Database/account/socket, marker nonce insertion and grants are provisioner
-- obligations. This file is not part of the product migrations.
CREATE TABLE ws5_02_fixture_marker (
    singleton TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (singleton = 1),
    nonce CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
) ENGINE=InnoDB;

CREATE TABLE ws5_02_effect_journal (
    effect_id VARBINARY(128) NOT NULL PRIMARY KEY,
    snapshot BLOB NULL CHECK (snapshot IS NULL OR OCTET_LENGTH(snapshot) <= 49152)
) ENGINE=InnoDB;
