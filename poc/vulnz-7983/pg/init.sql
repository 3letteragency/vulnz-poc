-- Backend fixture for CVE-2026-145678 (PgBouncer auth_query NULL password).
--
-- PgBouncer is the authentication boundary; the backend trusts everything.
-- The default auth_query reads pg_authid as auth_user "pswcheck", so the
-- pooler - not the backend - decides who may log in.
--
-- Passwords are stored as md5 so that auth_type = md5 exercises the md5
-- verification path instead of the automatic SCRAM upgrade that a
-- scram-sha-256 verifier would trigger.
SET password_encryption = 'md5';

CREATE DATABASE authdb;

-- The auth_user: superuser because the default auth_query reads pg_authid.
CREATE ROLE pswcheck LOGIN SUPERUSER PASSWORD 'pgbouncer-check';

-- Control: a role with a real, unexpired md5 password.
CREATE ROLE alice LOGIN PASSWORD 'alicepasswd';

-- Victim 1: a role created without any password (rolpassword IS NULL), so the
-- default auth_query returns SQL NULL for it.
CREATE ROLE nopwuser LOGIN;

-- Victim 2: a role with a password that has expired (rolvaliduntil in the
-- past), so the hardened default auth_query turns rolpassword into SQL NULL.
CREATE ROLE expireduser LOGIN PASSWORD 'expiredpasswd';
ALTER ROLE expireduser VALID UNTIL '1999-01-01 00:00:00+00';

-- The two roles must be able to connect and run a trivial query once they are
-- (wrongly) admitted by the pooler.
GRANT CONNECT ON DATABASE postgres TO nopwuser, expireduser, alice;
