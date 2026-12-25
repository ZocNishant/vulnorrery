#!/usr/bin/env bash
# Runs once, on an empty data volume, from /docker-entrypoint-initdb.d/.
# The body is a subshell so that, if the entrypoint sources this file instead of
# executing it, the shell options below do not leak into the entrypoint.
(
    set -euo pipefail
    set +x # a trace would print the passwords

    : "${POSTGRES_PASSWORD:?must be set}"
    : "${MIGRATION_OWNER_PASSWORD:?must be set}"
    : "${ANALYST_READER_PASSWORD:?must be set}"
    : "${COMMANDER_READER_PASSWORD:?must be set}"
    : "${INGESTION_WRITER_PASSWORD:?must be set}"
    : "${CHECKPOINT_WRITER_PASSWORD:?must be set}"

    # A shared password would let one login open another. Report every pair, by name
    # only. The quoted right-hand side is compared literally, not as a pattern.
    seen=()
    duplicates=0
    for name in POSTGRES_PASSWORD MIGRATION_OWNER_PASSWORD ANALYST_READER_PASSWORD \
        COMMANDER_READER_PASSWORD INGESTION_WRITER_PASSWORD CHECKPOINT_WRITER_PASSWORD; do
        # The ${seen[@]+...} form lets bash 3.2 expand an empty array under set -u.
        for other in ${seen[@]+"${seen[@]}"}; do
            if [[ "${!name}" == "${!other}" ]]; then
                echo "init-roles.sh: duplicate password in $other and $name" >&2
                duplicates=1
            fi
        done
        seen+=("$name")
    done
    if ((duplicates)); then
        exit 1
    fi

    superuser="${POSTGRES_USER:-postgres}"

    # Passwords are read with \getenv (never passed as arguments) and quoted by
    # psql through :'var'. The heredoc is quoted: the shell expands nothing in it.
    psql -v ON_ERROR_STOP=1 --no-psqlrc \
        --username "$superuser" --dbname "${POSTGRES_DB:-$superuser}" <<'SQL'
\getenv migration_owner_password MIGRATION_OWNER_PASSWORD
\getenv analyst_reader_password ANALYST_READER_PASSWORD
\getenv commander_reader_password COMMANDER_READER_PASSWORD
\getenv ingestion_writer_password INGESTION_WRITER_PASSWORD
\getenv checkpoint_writer_password CHECKPOINT_WRITER_PASSWORD

-- Keep a failing CREATE ROLE from logging its PASSWORD literal.
SET log_min_error_statement = panic;

BEGIN;

CREATE ROLE migration_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS PASSWORD :'migration_owner_password';
CREATE ROLE analyst_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS PASSWORD :'analyst_reader_password';
CREATE ROLE commander_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS PASSWORD :'commander_reader_password';
CREATE ROLE ingestion_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS PASSWORD :'ingestion_writer_password';
CREATE ROLE checkpoint_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS PASSWORD :'checkpoint_writer_password';

-- Created by the superuser because migration_owner cannot create it.
CREATE EXTENSION vector;

REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE postgres, template1 FROM PUBLIC;

GRANT CONNECT ON DATABASE :"DBNAME" TO
    migration_owner, analyst_reader, commander_reader, ingestion_writer, checkpoint_writer;
GRANT USAGE ON SCHEMA public TO
    migration_owner, analyst_reader, commander_reader, ingestion_writer, checkpoint_writer;
GRANT CREATE ON SCHEMA public TO migration_owner;

-- Large objects would let a read-only role write data: revoke the whole family.
-- Revokes on pg_catalog are local-superuser hardening; they may not apply on
-- managed Postgres (Neon) without superuser rights.
-- The revoke covers only this database and only runs on an empty volume.
-- (TEMPORARY on this database is already revoked by REVOKE ALL ON DATABASE above.)
DO $$
DECLARE
    fn regprocedure;
BEGIN
    FOR fn IN
        SELECT oid::regprocedure FROM pg_proc
        WHERE pronamespace = 'pg_catalog'::regnamespace
          AND (proname LIKE 'lo\_%' OR proname IN ('loread', 'lowrite'))
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', fn);
    END LOOP;
END
$$;

COMMIT;
SQL
)
