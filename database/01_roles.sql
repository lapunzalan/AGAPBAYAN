-- =====================================================================
-- AGAPBAYAN  |  01_roles.sql  |  Roles, database, schema, baseline security
-- Barangay San Francisco, Santo Tomas, Batangas
--
-- RUN AS : a PostgreSQL superuser, using psql (uses \gexec and \connect)
--          psql -U postgres -f 01_roles.sql
-- SAFE TO RE-RUN (idempotent). Existing role passwords are NEVER overwritten.
--
-- !!! REPLACE every CHANGE_ME_* password below BEFORE production, or run
-- !!! ALTER ROLE <name> PASSWORD '...' immediately after this script.
-- =====================================================================
\set ON_ERROR_STOP on

-- ---------------------------------------------------------------------
-- 1. Object-owner role (NOLOGIN). Owns the schema and every object, so
--    SECURITY DEFINER routines never run as a superuser.
-- ---------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agap_owner') THEN
    CREATE ROLE agap_owner NOLOGIN;
  END IF;
END $$;

-- ---------------------------------------------------------------------
-- 2. Application login roles (one per PHP connection purpose)
--      agap_auth          -> login.php        (credential lookup only)
--      agap_resident_auth -> resident portal  (identity lookup only)
--      agap_admin         -> admin.php        (full app functionality)
--      agap_health_worker -> health-reports.php, inventory.php, community.php
--      agap_guest         -> guest.php / index.php public pages
-- ---------------------------------------------------------------------
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT * FROM (VALUES
      ('agap_auth',          'CHANGE_ME_auth_2026',          20),
      ('agap_resident_auth', 'CHANGE_ME_resident_2026',      20),
      ('agap_admin',         'CHANGE_ME_admin_2026',         20),
      ('agap_health_worker', 'CHANGE_ME_healthworker_2026',  50),
      ('agap_guest',         'CHANGE_ME_guest_2026',         50)
    ) AS v(rolname, pw, conn_limit)
  LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.rolname) THEN
      EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L CONNECTION LIMIT %s',
                     r.rolname, r.pw, r.conn_limit);
    ELSE
      EXECUTE format('ALTER ROLE %I LOGIN CONNECTION LIMIT %s', r.rolname, r.conn_limit);
    END IF;
    EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r.rolname);
  END LOOP;
END $$;

-- ---------------------------------------------------------------------
-- 3. Streaming-replication role (used only by the standby; see 08 guide)
-- ---------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator') THEN
    CREATE ROLE replicator REPLICATION LOGIN PASSWORD 'CHANGE_ME_replicator_2026' CONNECTION LIMIT 5;
  END IF;
  ALTER ROLE replicator NOSUPERUSER NOCREATEDB NOCREATEROLE;
END $$;

-- ---------------------------------------------------------------------
-- 4. Database (created only if missing) then connect to it
-- ---------------------------------------------------------------------
SELECT 'CREATE DATABASE agapbayan OWNER agap_owner'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'agapbayan')
\gexec

\connect agapbayan

-- ---------------------------------------------------------------------
-- 5. Extensions (need superuser; both are "trusted"/contrib extensions)
--    pgcrypto : bcrypt hashing for seed users only
--    pg_trgm  : fast ILIKE / '%text%' search (used in 04_indexes.sql)
-- ---------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_trgm  WITH SCHEMA public;

-- ---------------------------------------------------------------------
-- 6. Database-level least privilege
-- ---------------------------------------------------------------------
REVOKE ALL ON DATABASE agapbayan FROM PUBLIC;
GRANT  ALL ON DATABASE agapbayan TO agap_owner;
GRANT  CONNECT ON DATABASE agapbayan
       TO agap_auth, agap_resident_auth, agap_admin, agap_health_worker, agap_guest;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- ---------------------------------------------------------------------
-- 7. Application schema (everything lives in "agapbayan", not "public")
-- ---------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS agapbayan AUTHORIZATION agap_owner;
REVOKE ALL ON SCHEMA agapbayan FROM PUBLIC;
GRANT  USAGE ON SCHEMA agapbayan
       TO agap_auth, agap_resident_auth, agap_admin, agap_health_worker, agap_guest;

-- ---------------------------------------------------------------------
-- 8. Per-role session defaults: unqualified function names in PHP, and
--    timeouts that protect the server from runaway queries.
-- ---------------------------------------------------------------------
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['agap_auth','agap_resident_auth','agap_admin','agap_health_worker','agap_guest']
  LOOP
    EXECUTE format('ALTER ROLE %I IN DATABASE agapbayan SET search_path = agapbayan, public', r);
    EXECUTE format('ALTER ROLE %I IN DATABASE agapbayan SET idle_in_transaction_session_timeout = %L', r, '30s');
  END LOOP;
  ALTER ROLE agap_guest          IN DATABASE agapbayan SET statement_timeout = '5s';
  ALTER ROLE agap_auth           IN DATABASE agapbayan SET statement_timeout = '5s';
  ALTER ROLE agap_resident_auth  IN DATABASE agapbayan SET statement_timeout = '5s';
  ALTER ROLE agap_health_worker  IN DATABASE agapbayan SET statement_timeout = '30s';
  ALTER ROLE agap_admin          IN DATABASE agapbayan SET statement_timeout = '60s';
END $$;

-- ---------------------------------------------------------------------
-- 9. Default privileges for objects later created by agap_owner:
--    nothing is executable/readable by PUBLIC. Grants are explicit and
--    live at the end of 05_functions.sql and 06_procedures.sql.
-- ---------------------------------------------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner IN SCHEMA agapbayan REVOKE ALL ON TABLES    FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner IN SCHEMA agapbayan REVOKE ALL ON SEQUENCES FROM PUBLIC;

-- NOTE: app roles get NO direct table privileges. All data access goes through
-- SECURITY DEFINER functions/procedures (05, 06). A SQL-injection bug in PHP
-- therefore cannot read or modify arbitrary tables.

-- ---------------------------------------------------------------------
-- 10. Verification
-- ---------------------------------------------------------------------
SELECT rolname, rolcanlogin, rolreplication, rolsuper, rolconnlimit
FROM   pg_roles
WHERE  rolname IN ('agap_owner','agap_auth','agap_resident_auth','agap_admin',
                   'agap_health_worker','agap_guest','replicator')
ORDER  BY rolname;
