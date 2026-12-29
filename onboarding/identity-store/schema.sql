-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
-- The identity store (ADR 0092 D9). An administrator runs this once. The connector's own user can add and read changes,
-- and neither alter nor delete one. Names it can replace and delete, because a person may ask for that.
CREATE DATABASE IF NOT EXISTS identity CHARACTER SET binary;
CREATE TABLE IF NOT EXISTS identity.changes (
  tenant  BINARY(16)      NOT NULL,
  number  BIGINT UNSIGNED NOT NULL,
  record  VARBINARY(5248) NOT NULL,
  -- the primary key is what keeps two writers from both adding the change with the same number
  PRIMARY KEY (tenant, number)
) ENGINE = InnoDB;
-- Sealed like the changes, and bound to the person's number.
CREATE TABLE IF NOT EXISTS identity.names (
  tenant  BINARY(16)      NOT NULL,
  person  BIGINT UNSIGNED NOT NULL,
  name    VARBINARY(512)  NOT NULL,
  PRIMARY KEY (tenant, person)
) ENGINE = InnoDB;
-- The record of who did what (ADR 0092 D8), sealed. One year, then the database deletes it by itself. The last entry of each
-- customer stays, however old: the next one is only added behind it.
CREATE TABLE IF NOT EXISTS identity.entries (
  tenant  BINARY(16)      NOT NULL,
  number  BIGINT UNSIGNED NOT NULL,
  record  VARBINARY(2048) NOT NULL,
  -- when it arrived, by the database's clock
  at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant, number),
  KEY (at)
) ENGINE = InnoDB;
CREATE EVENT IF NOT EXISTS identity.one_year ON SCHEDULE EVERY 1 DAY DO
  DELETE old FROM identity.entries old JOIN identity.entries next ON next.tenant = old.tenant AND next.number = old.number + 1
  WHERE old.at < NOW() - INTERVAL 1 YEAR;
-- CREATE USER 'connector'@'%' IDENTIFIED BY '...' REQUIRE SSL;
-- GRANT SELECT, INSERT ON identity.changes TO 'connector'@'%';
-- GRANT SELECT, INSERT (tenant, number, record) ON identity.entries TO 'connector'@'%';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON identity.names TO 'connector'@'%';
