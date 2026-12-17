BEGIN;
CREATE SCHEMA IF NOT EXISTS roster;
CREATE TABLE IF NOT EXISTS roster.accounts (
  uid bytea PRIMARY KEY CHECK (octet_length(uid)=32),
  enabled boolean NOT NULL,
  account_role text NOT NULL,
  created bigint NOT NULL,
  max_ips integer NOT NULL,
  limit_gb numeric NOT NULL,
  subscription bytea NOT NULL CHECK(octet_length(subscription)=32),
  metadata bytea NOT NULL,
  revision bytea NOT NULL CHECK(octet_length(revision)=32),
  present boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS accounts_by_role ON roster.accounts (account_role,enabled) WHERE present;
CREATE INDEX IF NOT EXISTS accounts_by_sub ON roster.accounts (subscription) WHERE present;
REVOKE ALL ON SCHEMA roster FROM PUBLIC;
GRANT USAGE ON SCHEMA roster TO panai_roster;
GRANT INSERT,SELECT,UPDATE ON roster.accounts TO panai_roster;
COMMIT;
