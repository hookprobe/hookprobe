-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
-- The identity store (ADR 0092 D9). An administrator runs this once. The connector's own user can add and read, and
-- nothing else: it can neither change nor delete a record, nor make a table.
CREATE DATABASE IF NOT EXISTS identity CHARACTER SET binary;
CREATE TABLE IF NOT EXISTS identity.changes (
  tenant  BINARY(16)      NOT NULL,
  number  BIGINT UNSIGNED NOT NULL,
  record  VARBINARY(5248) NOT NULL,
  -- the primary key is what keeps two writers from both adding the change with the same number
  PRIMARY KEY (tenant, number)
) ENGINE = InnoDB;
-- CREATE USER 'connector'@'%' IDENTIFIED BY '...' REQUIRE SSL;
-- GRANT SELECT, INSERT ON identity.changes TO 'connector'@'%';
