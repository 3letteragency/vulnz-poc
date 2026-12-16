-- `postgres` is a backend superuser with the REPLICATION attribute.  It is
-- deliberately *not* listed in PgBouncer's auth_file: a normal login for it is
-- supposed to go through the LDAP HBA rule (and fails, because the directory
-- has no such user).
ALTER ROLE postgres WITH REPLICATION LOGIN;

-- Regular application user: exists in the directory as uid=alice and in the
-- backend, so the LDAP control case can complete a real query.
CREATE ROLE alice LOGIN;
