-- =====================================================================
-- AGAPBAYAN  |  database.sql  |  Complete database setup in ONE file
-- Barangay San Francisco, Santo Tomas, Batangas
--
-- CONTENTS (executed in this order)
--   PART 1  Roles, database, schema, baseline security   (superuser)
--   PART 2  Tables, keys, CHECK constraints              (agap_owner)
--   --      OPTIONAL: seed data (1M+ rows)               (-v load_seed=1)
--   PART 3  Indexes (+ optional EXPLAIN proof)           (agap_owner)
--   PART 4  Read / report functions + EXECUTE grants     (agap_owner)
--   PART 5  Write procedures + EXECUTE grants            (agap_owner)
--   PART 6  Triggers: audit, stock, status, timestamps   (agap_owner)
--
-- HOW TO RUN (psql 13+, as a PostgreSQL superuser, from the folder that
-- contains this file):
--   Structure only : psql -U postgres -f database.sql
--   + seed data    : psql -U postgres -v load_seed=1 -f database.sql
--   + EXPLAIN demo : psql -U postgres -v run_explain=1 -f database.sql
--   + trigger demo : psql -U postgres -v load_seed=1 -v run_demo=1 -f database.sql
--   (flags can be combined)
--
-- WHY THE ORDER MATTERS
--   * The seed is loaded BEFORE indexes (faster bulk load) and BEFORE
--     triggers (so 1M rows are not audited one by one).
--   * Functions come before procedures and triggers that call them.
--
-- SAFE TO RE-RUN (idempotent). Existing role passwords are NEVER overwritten.
-- Requires psql (uses \gexec, \connect, \if, \ir).
-- =====================================================================
\set ON_ERROR_STOP on

-- #####################################################################
-- PART 1  |  ROLES, DATABASE, SCHEMA, BASELINE SECURITY
--          Run as: PostgreSQL superuser
-- #####################################################################
-- Barangay San Francisco, Santo Tomas, Batangas
--
-- SAFE TO RE-RUN (idempotent). Existing role passwords are NEVER overwritten.
--
-- !!! REPLACE every CHANGE_ME_* password below BEFORE production, or run
-- !!! ALTER ROLE <name> PASSWORD '...' immediately after this script.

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
      ('agap_auth',          'AuthPass!2026',          20),
      ('agap_resident_auth', 'ResidentPass!2026',      20),
      ('agap_admin',         'AdminPass!2026',         20),
      ('agap_health_worker', 'HealthWorkerPass!2026',  50),
      ('agap_guest',         'GuestPass!2026',         50)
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
-- 3. Streaming-replication role (used only by the standby; see the HA failover guide in database/README.md)
-- ---------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator') THEN
    CREATE ROLE replicator REPLICATION LOGIN PASSWORD 'ReplicatorPass!2026' CONNECTION LIMIT 5;  END IF;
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
--    pg_trgm  : fast ILIKE / '%text%' search (used in Part 3 (indexes))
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
--    live at the end of Part 4 (functions) and Part 5 (procedures).
-- ---------------------------------------------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner IN SCHEMA agapbayan REVOKE ALL ON TABLES    FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE agap_owner IN SCHEMA agapbayan REVOKE ALL ON SEQUENCES FROM PUBLIC;

-- NOTE: app roles get NO direct table privileges. All data access goes through
-- SECURITY DEFINER functions/procedures (Parts 4 and 5). A SQL-injection bug in PHP
-- therefore cannot read or modify arbitrary tables.

-- ---------------------------------------------------------------------
-- 10. Verification
-- ---------------------------------------------------------------------
SELECT rolname, rolcanlogin, rolreplication, rolsuper, rolconnlimit
FROM   pg_roles
WHERE  rolname IN ('agap_owner','agap_auth','agap_resident_auth','agap_admin',
                   'agap_health_worker','agap_guest','replicator')
ORDER  BY rolname;

-- #####################################################################
-- PART 2  |  SCHEMA: TABLES, KEYS, CHECK CONSTRAINTS
--          Idempotent: CREATE ... IF NOT EXISTS. Objects owned by agap_owner (NOT a superuser).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- puroks : the sitios/puroks of the barangay
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS puroks (
  purok_id        integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  purok_name      varchar(60)  NOT NULL,
  description     text,
  household_count integer      NOT NULL DEFAULT 0,
  is_active       boolean      NOT NULL DEFAULT true,
  created_at      timestamptz  NOT NULL DEFAULT now(),
  updated_at      timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT uq_puroks_name        UNIQUE (purok_name),
  CONSTRAINT ck_puroks_name_nonblank CHECK (btrim(purok_name) <> ''),
  CONSTRAINT ck_puroks_households  CHECK (household_count >= 0)
);

-- ---------------------------------------------------------------------
-- users : staff accounts (admin, health workers). Password = bcrypt hash
--         produced by PHP password_hash(); verified by PHP password_verify().
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  user_id         integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username        varchar(50)  NOT NULL,
  password_hash   text         NOT NULL,
  full_name       varchar(120) NOT NULL,
  email           varchar(120),
  role            varchar(20)  NOT NULL,
  is_active       boolean      NOT NULL DEFAULT true,
  failed_attempts smallint     NOT NULL DEFAULT 0,
  locked_until    timestamptz,
  last_login_at   timestamptz,
  last_login_ip   inet,
  created_at      timestamptz  NOT NULL DEFAULT now(),
  updated_at      timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_users_username CHECK (username ~ '^[A-Za-z0-9._-]{3,50}$'),
  CONSTRAINT ck_users_role     CHECK (role IN ('admin','health_worker')),
  CONSTRAINT ck_users_email    CHECK (email IS NULL OR email ~ '^[^@\s]+@[^@\s]+$'),
  CONSTRAINT ck_users_failed   CHECK (failed_attempts >= 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_ci ON users (lower(username));
-- Login matches by email too, so an email may belong to only one account.
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_ci ON users (lower(email)) WHERE email IS NOT NULL;

-- ---------------------------------------------------------------------
-- residents
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS residents (
  resident_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  purok_id      integer      NOT NULL REFERENCES puroks (purok_id) ON UPDATE CASCADE ON DELETE RESTRICT,
  first_name    varchar(80)  NOT NULL,
  middle_name   varchar(80),
  last_name     varchar(80)  NOT NULL,
  sex           char(1)      NOT NULL,
  birth_date    date         NOT NULL,
  civil_status  varchar(15)  NOT NULL DEFAULT 'Single',
  contact_no    varchar(20),
  address_line  varchar(200),
  is_pwd        boolean      NOT NULL DEFAULT false,
  is_active     boolean      NOT NULL DEFAULT true,
  created_at    timestamptz  NOT NULL DEFAULT now(),
  updated_at    timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_res_first   CHECK (btrim(first_name) <> ''),
  CONSTRAINT ck_res_last    CHECK (btrim(last_name)  <> ''),
  CONSTRAINT ck_res_sex     CHECK (sex IN ('M','F')),
  CONSTRAINT ck_res_birth   CHECK (birth_date >= DATE '1900-01-01' AND birth_date <= current_date),
  CONSTRAINT ck_res_civil   CHECK (civil_status IN ('Single','Married','Widowed','Separated')),
  CONSTRAINT ck_res_contact CHECK (contact_no IS NULL OR contact_no ~ '^[0-9+() -]{7,20}$')
);

-- ---------------------------------------------------------------------
-- health_services : catalogue of services offered by the barangay health station
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS health_services (
  service_id    integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  service_code  varchar(20)  NOT NULL,
  service_name  varchar(120) NOT NULL,
  category      varchar(30)  NOT NULL DEFAULT 'Other',
  description   text,
  is_active     boolean      NOT NULL DEFAULT true,
  created_at    timestamptz  NOT NULL DEFAULT now(),
  updated_at    timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT uq_services_code UNIQUE (service_code),
  CONSTRAINT uq_services_name UNIQUE (service_name),
  CONSTRAINT ck_services_cat  CHECK (category IN ('Consultation','Immunization','Maternal Care','Child Care',
                                                  'Dental','Nutrition','Screening','Referral','Other')),
  CONSTRAINT ck_services_code CHECK (service_code ~ '^[A-Z0-9_-]{2,20}$')
);

-- ---------------------------------------------------------------------
-- health_reports : MAIN HIGH-VOLUME TRANSACTIONAL TABLE (1M+ rows, see seed.sql)
--   purok_id is a deliberate, trigger-maintained snapshot of the resident's
--   purok at visit time (fast purok reporting without joining residents).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS health_reports (
  report_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  resident_id     bigint       NOT NULL REFERENCES residents (resident_id)       ON UPDATE CASCADE ON DELETE RESTRICT,
  purok_id        integer      NOT NULL REFERENCES puroks (purok_id)             ON UPDATE CASCADE ON DELETE RESTRICT,
  service_id      integer      NOT NULL REFERENCES health_services (service_id)  ON UPDATE CASCADE ON DELETE RESTRICT,
  recorded_by     integer      NOT NULL REFERENCES users (user_id)               ON UPDATE CASCADE ON DELETE RESTRICT,
  visit_date      date         NOT NULL,
  visit_type      varchar(20)  NOT NULL DEFAULT 'Walk-in',
  chief_complaint varchar(200) NOT NULL,
  diagnosis       varchar(200),
  temperature_c   numeric(3,1),
  bp_systolic     smallint,
  bp_diastolic    smallint,
  status          varchar(15)  NOT NULL DEFAULT 'Pending',
  remarks         text,
  completed_at    timestamptz,
  created_at      timestamptz  NOT NULL DEFAULT now(),
  updated_at      timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_hr_visit_date  CHECK (visit_date <= current_date),
  CONSTRAINT ck_hr_visit_type  CHECK (visit_type IN ('Walk-in','Scheduled','Home Visit','Outreach')),
  CONSTRAINT ck_hr_complaint   CHECK (btrim(chief_complaint) <> ''),
  CONSTRAINT ck_hr_temp        CHECK (temperature_c IS NULL OR temperature_c BETWEEN 30 AND 45),
  CONSTRAINT ck_hr_bp_pair     CHECK ((bp_systolic IS NULL) = (bp_diastolic IS NULL)),
  CONSTRAINT ck_hr_bp_range    CHECK (bp_systolic  IS NULL OR (bp_systolic  BETWEEN 50 AND 260
                                                           AND bp_diastolic BETWEEN 30 AND 160
                                                           AND bp_systolic > bp_diastolic)),
  CONSTRAINT ck_hr_status      CHECK (status IN ('Pending','In Progress','Completed','Referred','Cancelled')),
  CONSTRAINT ck_hr_diag_needed CHECK (status NOT IN ('Completed','Referred') OR diagnosis IS NOT NULL),
  CONSTRAINT ck_hr_completed   CHECK (status <> 'Completed' OR completed_at IS NOT NULL)
);

-- ---------------------------------------------------------------------
-- inventory_items : medicines, vaccines, supplies
--   current_stock is maintained ONLY by the trigger in Part 6 (triggers)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS inventory_items (
  item_id        integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sku            varchar(30)  NOT NULL,
  item_name      varchar(150) NOT NULL,
  category       varchar(30)  NOT NULL DEFAULT 'Other',
  unit           varchar(20)  NOT NULL,
  current_stock  integer      NOT NULL DEFAULT 0,
  reorder_level  integer      NOT NULL DEFAULT 10,
  expiry_date    date,
  is_active      boolean      NOT NULL DEFAULT true,
  created_at     timestamptz  NOT NULL DEFAULT now(),
  updated_at     timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT uq_items_sku       UNIQUE (sku),
  CONSTRAINT ck_items_name      CHECK (btrim(item_name) <> ''),
  CONSTRAINT ck_items_category  CHECK (category IN ('Medicine','Vaccine','Medical Supply','Equipment','Hygiene','Other')),
  CONSTRAINT ck_items_stock     CHECK (current_stock >= 0),
  CONSTRAINT ck_items_reorder   CHECK (reorder_level >= 0)
);

-- ---------------------------------------------------------------------
-- inventory_transactions : stock movements (high volume)
--   IN, RETURN add stock;  OUT, DISPOSE remove stock.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS inventory_transactions (
  txn_id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id       integer      NOT NULL REFERENCES inventory_items (item_id)   ON UPDATE CASCADE ON DELETE RESTRICT,
  txn_type      varchar(10)  NOT NULL,
  quantity      integer      NOT NULL,
  txn_date      timestamptz  NOT NULL DEFAULT now(),
  performed_by  integer      NOT NULL REFERENCES users (user_id)             ON UPDATE CASCADE ON DELETE RESTRICT,
  report_id     bigint       REFERENCES health_reports (report_id)           ON UPDATE CASCADE ON DELETE SET NULL,
  purok_id      integer      REFERENCES puroks (purok_id)                    ON UPDATE CASCADE ON DELETE SET NULL,
  remarks       text,
  created_at    timestamptz  NOT NULL DEFAULT now(),
  updated_at    timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_txn_type     CHECK (txn_type IN ('IN','OUT','RETURN','DISPOSE')),
  CONSTRAINT ck_txn_qty      CHECK (quantity > 0),
  CONSTRAINT ck_txn_report   CHECK (report_id IS NULL OR txn_type = 'OUT')
);

-- ---------------------------------------------------------------------
-- announcements
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS announcements (
  announcement_id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title           varchar(200) NOT NULL,
  body            text         NOT NULL,
  category        varchar(20)  NOT NULL DEFAULT 'General',
  is_published    boolean      NOT NULL DEFAULT false,
  publish_at      timestamptz,
  expires_at      timestamptz,
  created_by      integer      NOT NULL REFERENCES users (user_id) ON UPDATE CASCADE ON DELETE RESTRICT,
  created_at      timestamptz  NOT NULL DEFAULT now(),
  updated_at      timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_ann_title    CHECK (btrim(title) <> ''),
  CONSTRAINT ck_ann_body     CHECK (btrim(body)  <> ''),
  CONSTRAINT ck_ann_category CHECK (category IN ('General','Health Alert','Event','Schedule','Emergency')),
  CONSTRAINT ck_ann_window   CHECK (expires_at IS NULL OR publish_at IS NULL OR expires_at > publish_at)
);

-- ---------------------------------------------------------------------
-- audit_log : append-only change history (filled by triggers, see Part 6)
--   changed_by intentionally has no FK so history survives user changes.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
  audit_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  table_name  text         NOT NULL,
  record_id   text         NOT NULL,
  action      varchar(6)   NOT NULL,
  old_data    jsonb,
  new_data    jsonb,
  changed_by  integer,
  db_user     name         NOT NULL DEFAULT current_user,
  changed_at  timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_audit_action CHECK (action IN ('INSERT','UPDATE','DELETE'))
);

-- ---------------------------------------------------------------------
-- concern_reports : concerns submitted by residents through the public portal
--   (guest.php "Report a Concern"). Rows are written ONLY by fn_submit_concern()
--   and read by fn_my_concerns() (resident) / fn_list_concerns() (staff).
--   The reference number shown to residents is 'CR-' + zero-padded concern_id.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS concern_reports (
  concern_id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  reporter_name       varchar(120) NOT NULL,
  reporter_birth_date date         NOT NULL,
  contact_no          varchar(20),
  category            varchar(30)  NOT NULL,
  purok_id            integer      REFERENCES puroks (purok_id)       ON UPDATE CASCADE ON DELETE RESTRICT,
  resident_id         bigint       REFERENCES residents (resident_id) ON UPDATE CASCADE ON DELETE SET NULL,
  description         varchar(500) NOT NULL,
  status              varchar(15)  NOT NULL DEFAULT 'Received',
  public_note         varchar(300),
  handled_by          integer      REFERENCES users (user_id)         ON UPDATE CASCADE ON DELETE SET NULL,
  created_at          timestamptz  NOT NULL DEFAULT now(),
  updated_at          timestamptz  NOT NULL DEFAULT now(),
  CONSTRAINT ck_cr_name     CHECK (btrim(reporter_name) <> ''),
  CONSTRAINT ck_cr_birth    CHECK (reporter_birth_date >= DATE '1900-01-01' AND reporter_birth_date <= current_date),
  CONSTRAINT ck_cr_contact  CHECK (contact_no IS NULL OR contact_no ~ '^[0-9+() -]{7,20}$'),
  CONSTRAINT ck_cr_category CHECK (category IN ('Fever','Cough','Flu-like symptoms','Diarrhea','Skin concern',
                                                'Environmental concern','Other')),
  CONSTRAINT ck_cr_desc     CHECK (char_length(btrim(description)) BETWEEN 10 AND 500),
  CONSTRAINT ck_cr_status   CHECK (status IN ('Received','Under Review','Resolved','Closed'))
);

-- ---------------------------------------------------------------------
-- Table documentation
-- ---------------------------------------------------------------------
COMMENT ON TABLE health_reports          IS 'High-volume health visit records (1M+ rows seeded by seed.sql).';
COMMENT ON COLUMN health_reports.purok_id IS 'Snapshot of resident purok at time of visit; set by trigger.';
COMMENT ON TABLE inventory_items         IS 'current_stock is maintained by trigger trg_inventory_txn_stock only.';
COMMENT ON TABLE inventory_transactions  IS 'IN/RETURN add stock, OUT/DISPOSE remove stock.';
COMMENT ON TABLE audit_log               IS 'Append-only. UPDATE/DELETE are blocked by trigger.';
COMMENT ON TABLE concern_reports         IS 'Resident-submitted concerns (public portal). Written only via fn_submit_concern().';

-- ---------------------------------------------------------------------
-- Portal self-registration support (safe to re-run on an existing database)
--   * concern_reports keeps the reporter's name in three parts
--   * residents.sex becomes optional: a resident auto-registered from the
--     public portal never gave a sex, so staff complete it later
--   * residents.registered_via tells staff which records came from the portal
--   * A missing middle name is stored as NULL (blank), never as 'N/A'
-- ---------------------------------------------------------------------
ALTER TABLE residents       ALTER COLUMN sex DROP NOT NULL;
ALTER TABLE residents       ADD COLUMN IF NOT EXISTS registered_via       varchar(10) NOT NULL DEFAULT 'staff';
ALTER TABLE concern_reports ADD COLUMN IF NOT EXISTS reporter_last_name   varchar(80);
ALTER TABLE concern_reports ADD COLUMN IF NOT EXISTS reporter_first_name  varchar(80);
ALTER TABLE concern_reports ADD COLUMN IF NOT EXISTS reporter_middle_name varchar(80);   -- middle INITIAL
ALTER TABLE concern_reports ADD COLUMN IF NOT EXISTS address_line         varchar(200);  -- exact address / landmark

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'ck_res_via' AND conrelid = 'agapbayan.residents'::regclass) THEN
    ALTER TABLE residents ADD CONSTRAINT ck_res_via CHECK (registered_via IN ('staff','portal'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'ck_cr_middle' AND conrelid = 'agapbayan.concern_reports'::regclass) THEN
    ALTER TABLE concern_reports ADD CONSTRAINT ck_cr_middle
      CHECK (reporter_middle_name IS NULL
             OR (btrim(reporter_middle_name) <> '' AND lower(btrim(reporter_middle_name)) NOT IN ('n/a','na')));
  END IF;
END $$;

COMMENT ON COLUMN residents.registered_via IS 'staff = entered by staff; portal = auto-registered from a public concern report (sex, civil status, purok to be completed by staff).';
COMMENT ON COLUMN concern_reports.reporter_middle_name IS 'Middle INITIAL (one letter). NULL (blank) when the reporter has none; never stores N/A.';
COMMENT ON COLUMN concern_reports.address_line IS 'Exact address / landmark given by the reporter. Required when no purok was chosen so staff can assign the purok later.';

-- ---------------------------------------------------------------------
-- Lock down: no PUBLIC access to anything. App roles have no table grants.
-- ---------------------------------------------------------------------
REVOKE ALL ON ALL TABLES    IN SCHEMA agapbayan FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA agapbayan FROM PUBLIC;

RESET ROLE;

SELECT table_name FROM information_schema.tables
WHERE table_schema = 'agapbayan' ORDER BY table_name;

-- ---------------------------------------------------------------------
-- OPTIONAL: seed data (1M+ health_reports). Enable with  -v load_seed=1
-- Expects seed.sql in the same folder as this file.
-- ---------------------------------------------------------------------
\if :{?load_seed}
  \ir seed.sql
\endif

-- #####################################################################
-- PART 3  |  INDEXES (+ optional EXPLAIN proof)
--          Idempotent (IF NOT EXISTS). On a LIVE system use CREATE INDEX CONCURRENTLY (not inside a transaction).
-- #####################################################################
-- Idempotent (IF NOT EXISTS). Plain CREATE INDEX is used (fast, brief write
-- lock). On a LIVE system with traffic, switch to CREATE INDEX CONCURRENTLY
-- (cannot run inside a transaction block).
-- Primary keys and UNIQUE constraints are already indexed in Part 2 (schema).
SET ROLE agap_owner;
SET search_path = agapbayan, public;
\timing on
SET maintenance_work_mem = '256MB';      -- speeds up index builds (session only)

-- =====================================================================
-- A. health_reports  (1,000,000+ rows)
-- =====================================================================
-- A1. Patient history: WHERE resident_id = ? ORDER BY visit_date DESC LIMIT n
--     (also supports the resident FK for fast joins and ON DELETE checks)
CREATE INDEX IF NOT EXISTS idx_hr_resident_visit
  ON health_reports (resident_id, visit_date DESC);

-- A2. Purok reports/dashboards. INCLUDE(status) enables index-only scans for
--     per-purok status counts without touching the heap.
CREATE INDEX IF NOT EXISTS idx_hr_purok_visit_status
  ON health_reports (purok_id, visit_date DESC) INCLUDE (status);

-- A3. Service utilisation reports and the service FK
CREATE INDEX IF NOT EXISTS idx_hr_service_visit
  ON health_reports (service_id, visit_date DESC);

-- A4. Status + recency listing (e.g. "all Referred this month")
CREATE INDEX IF NOT EXISTS idx_hr_status_visit
  ON health_reports (status, visit_date DESC);

-- A5. PARTIAL index: the live work queue is <1% of rows, so this index is tiny
--     and extremely fast for "show Pending / In Progress reports".
CREATE INDEX IF NOT EXISTS idx_hr_open_queue
  ON health_reports (visit_date DESC, report_id DESC)
  WHERE status IN ('Pending','In Progress');

-- A6. Date-range reports across all puroks (monthly dashboard)
CREATE INDEX IF NOT EXISTS idx_hr_visit_date
  ON health_reports (visit_date);

-- A7. FK support: staff activity lookups, safe user deletion checks
CREATE INDEX IF NOT EXISTS idx_hr_recorded_by
  ON health_reports (recorded_by, visit_date DESC);

-- A8. Text search (ILIKE '%fever%') via trigram GIN. The expression is the
--     SAME one used by fn_search_health_reports() in Part 4 (functions).
CREATE INDEX IF NOT EXISTS idx_hr_text_trgm
  ON health_reports
  USING gin ((coalesce(chief_complaint, '') || ' ' || coalesce(diagnosis, '')) gin_trgm_ops);

-- =====================================================================
-- B. residents
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_res_purok_active
  ON residents (purok_id) WHERE is_active;

CREATE INDEX IF NOT EXISTS idx_res_name_sort
  ON residents (last_name, first_name);

-- Name search: expression index matched by fn_search_residents()
CREATE INDEX IF NOT EXISTS idx_res_fullname_trgm
  ON residents USING gin ((lower(first_name || ' ' || last_name)) gin_trgm_ops);

-- Resident portal identity lookup
CREATE INDEX IF NOT EXISTS idx_res_identity_lookup
  ON residents (lower(last_name), lower(first_name), birth_date);

-- =====================================================================
-- C. inventory_items / inventory_transactions
-- =====================================================================
-- Low-stock partial index (predicate must match the query's predicate)
CREATE INDEX IF NOT EXISTS idx_items_low_stock
  ON inventory_items (current_stock) WHERE is_active AND current_stock <= reorder_level;

CREATE INDEX IF NOT EXISTS idx_items_expiry
  ON inventory_items (expiry_date) WHERE expiry_date IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_txn_item_date
  ON inventory_transactions (item_id, txn_date DESC);

CREATE INDEX IF NOT EXISTS idx_txn_type_date
  ON inventory_transactions (txn_type, txn_date DESC);

CREATE INDEX IF NOT EXISTS idx_txn_report
  ON inventory_transactions (report_id) WHERE report_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_txn_performed_by
  ON inventory_transactions (performed_by);

CREATE INDEX IF NOT EXISTS idx_txn_purok
  ON inventory_transactions (purok_id) WHERE purok_id IS NOT NULL;

-- =====================================================================
-- D. announcements, audit_log
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_ann_live
  ON announcements (publish_at DESC) WHERE is_published;

CREATE INDEX IF NOT EXISTS idx_ann_created_by
  ON announcements (created_by);

CREATE INDEX IF NOT EXISTS idx_audit_table_record
  ON audit_log (table_name, record_id, changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_changed_at
  ON audit_log (changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_new_data_gin
  ON audit_log USING gin (new_data jsonb_path_ops);

-- =====================================================================
-- E. Refresh statistics so the planner uses the new indexes
-- =====================================================================
ANALYZE puroks, users, health_services, residents, health_reports, inventory_items, inventory_transactions, announcements, audit_log;

-- Index sizes (report these in your documentation)
SELECT c.relname AS index_name, pg_size_pretty(pg_relation_size(c.oid)) AS size
FROM   pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE  n.nspname = 'agapbayan' AND c.relkind = 'i' AND c.relname LIKE 'idx\_%'
ORDER  BY pg_relation_size(c.oid) DESC;

-- ---------------------------------------------------------------------
-- OPTIONAL: EXPLAIN proof + before/after demo. Enable with  -v run_explain=1
-- Only meaningful AFTER the seed is loaded. The DROP INDEX demos take a
-- brief ACCESS EXCLUSIVE lock (rolled back): run off-hours.
-- ---------------------------------------------------------------------
\if :{?run_explain}

-- =====================================================================
-- F. EXPLAIN (ANALYZE, BUFFERS) -- run each and compare.
--    Look for: Index Scan / Index Only Scan / Bitmap Index Scan (good)
--    versus Parallel Seq Scan on health_reports (what you get without them).
-- =====================================================================

-- Q1. Resident history (expect: Index Scan using idx_hr_resident_visit,
--     ~20 buffers, sub-millisecond; no sort node)
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, visit_date, chief_complaint, status
FROM   health_reports
WHERE  resident_id = 1234
ORDER  BY visit_date DESC
LIMIT  20;

-- Q2. Open work queue (expect: Index Scan using idx_hr_open_queue, partial index)
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, resident_id, visit_date, status
FROM   health_reports
WHERE  status IN ('Pending','In Progress')
ORDER  BY visit_date DESC, report_id DESC
LIMIT  50;

-- Q3. Purok status breakdown, last 12 months
--     (expect: Index Only Scan / Bitmap scan on idx_hr_purok_visit_status)
EXPLAIN (ANALYZE, BUFFERS)
SELECT status, count(*)
FROM   health_reports
WHERE  purok_id = 3
  AND  visit_date >= current_date - interval '12 months'
GROUP  BY status;

-- Q4. Free-text search for a SELECTIVE term (expect: Bitmap Index Scan on idx_hr_text_trgm).
--     Note: for very common terms ('fever' ~7% of rows) with LIMIT, PostgreSQL correctly
--     prefers a sequential scan that stops after 50 hits; trigram indexes shine on rare terms.
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, chief_complaint, diagnosis
FROM   health_reports
WHERE  (coalesce(chief_complaint,'') || ' ' || coalesce(diagnosis,'')) ILIKE '%dengue%'
LIMIT  50;

-- Q5. Multi-table join with date filter
EXPLAIN (ANALYZE, BUFFERS)
SELECT p.purok_name, s.service_name, count(*) AS visits
FROM   health_reports h
JOIN   puroks p          ON p.purok_id   = h.purok_id
JOIN   health_services s ON s.service_id = h.service_id
WHERE  h.visit_date BETWEEN current_date - 30 AND current_date
GROUP  BY p.purok_name, s.service_name
ORDER  BY visits DESC
LIMIT  10;

-- Q6. Resident name search (expect: Bitmap Index Scan on idx_res_fullname_trgm)
EXPLAIN (ANALYZE, BUFFERS)
SELECT resident_id, first_name, last_name
FROM   residents
WHERE  lower(first_name || ' ' || last_name) LIKE '%jose dimaano%'
LIMIT  50;

-- Q7. Item ledger (expect: Index Scan using idx_txn_item_date)
EXPLAIN (ANALYZE, BUFFERS)
SELECT txn_id, txn_type, quantity, txn_date
FROM   inventory_transactions
WHERE  item_id = 5
ORDER  BY txn_date DESC
LIMIT  100;

-- Q8. Low-stock check. The table has only 30 rows, so a Seq Scan is the correct plan today;
--     idx_items_low_stock matters once the catalogue grows to thousands of items.
EXPLAIN (ANALYZE, BUFFERS)
SELECT item_id, item_name, current_stock, reorder_level
FROM   inventory_items
WHERE  is_active AND current_stock <= reorder_level;

-- =====================================================================
-- G. BEFORE / AFTER DEMONSTRATION (safe: DDL is rolled back)
--    Drops an index inside a transaction, shows the slower plan, then ROLLBACK
--    restores it. Takes a brief ACCESS EXCLUSIVE lock: run off-hours.
-- =====================================================================
BEGIN;
  DROP INDEX idx_hr_resident_visit;
  -- BEFORE: expect Parallel Seq Scan over 1M rows, thousands of buffers
  EXPLAIN (ANALYZE, BUFFERS)
  SELECT report_id, visit_date, chief_complaint, status
  FROM   health_reports WHERE resident_id = 1234 ORDER BY visit_date DESC LIMIT 20;
ROLLBACK;

BEGIN;
  DROP INDEX idx_hr_open_queue;
  DROP INDEX idx_hr_status_visit;
  -- BEFORE: no index covers status -> sequential scan + top-N sort
  EXPLAIN (ANALYZE, BUFFERS)
  SELECT report_id, resident_id, visit_date, status
  FROM   health_reports WHERE status IN ('Pending','In Progress')
  ORDER  BY visit_date DESC, report_id DESC LIMIT 50;
ROLLBACK;

\endif

-- =====================================================================
-- G. concern_reports
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_cr_resident   ON concern_reports (resident_id) WHERE resident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cr_reporter   ON concern_reports (reporter_birth_date, lower(reporter_name));
CREATE INDEX IF NOT EXISTS idx_cr_status     ON concern_reports (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cr_purok      ON concern_reports (purok_id) WHERE purok_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cr_handled_by ON concern_reports (handled_by) WHERE handled_by IS NOT NULL;

\timing off
RESET ROLE;

-- #####################################################################
-- PART 4  |  FUNCTIONS: read / report / auth lookups
--          Idempotent (CREATE OR REPLACE).
-- #####################################################################
-- Idempotent (CREATE OR REPLACE).
--
-- All public functions are SECURITY DEFINER (they run as agap_owner) with a
-- pinned search_path, so app roles need NO table privileges. EXECUTE is
-- granted explicitly per role at the bottom of this file.
--
-- PHP usage example:
--   $st = $pdo->prepare('SELECT * FROM fn_search_residents(:q, :purok, :lim, :off)');
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- Helper: escape LIKE wildcards in user input (prevents '%'/'_' abuse)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_escape_like(p_text text)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT replace(replace(replace(p_text, '\', '\\'), '%', '\%'), '_', '\_') $$;

-- ---------------------------------------------------------------------
-- Helper: normalise a middle INITIAL.
--   blank / N/A / none  ->  NULL (blank in records)
--   anything else       ->  its first letter, upper-case  ('s.' -> 'S', 'Santos' -> 'S')
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_clean_middle(p_text text)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$
  SELECT CASE
           WHEN nullif(btrim(coalesce(p_text, '')), '') IS NULL THEN NULL
           WHEN lower(regexp_replace(btrim(p_text), '[\s./-]', '', 'g'))
                IN ('na','none','nomiddlename','nomiddle','noinitial','nomiddleinitial') THEN NULL
           ELSE nullif(upper(left(regexp_replace(btrim(p_text), '[^[:alpha:]]', '', 'g'), 1)), '')
         END
$$;

-- ---------------------------------------------------------------------
-- Find the resident for a portal report, or register a new one automatically.
--   1. exact match on last + first + middle INITIAL + birth date -> that resident
--   2. same last + first + birth date, different/blank middle:
--        exactly one such resident                            -> that resident
--        several                                              -> NULL (ambiguous: staff decide)
--      (the resident login lookup ignores the middle name, so creating a
--       second record here would make that login ambiguous)
--   3. nobody matches                                         -> NEW resident (registered_via='portal')
-- A new resident gets the chosen purok, or the inactive "Unassigned" purok; the
-- address / landmark the reporter typed is saved so staff can assign the purok later.
-- Called only from trigger trg_concern_reports_bi (runs as agap_owner).
-- ---------------------------------------------------------------------
DROP FUNCTION IF EXISTS fn_resolve_resident(text, text, text, date, text, integer);
CREATE OR REPLACE FUNCTION fn_resolve_resident(
  p_last_name text, p_first_name text, p_middle_initial text, p_birth_date date,
  p_contact_no text DEFAULT NULL, p_purok_id integer DEFAULT NULL, p_address_line text DEFAULT NULL)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_last    text := btrim(coalesce(p_last_name, ''));
  v_first   text := btrim(coalesce(p_first_name, ''));
  v_mid     text := fn_clean_middle(p_middle_initial);
  v_addr    text := nullif(btrim(coalesce(p_address_line, '')), '');
  v_id      bigint;
  v_n       integer;
  v_purok   integer;
  v_contact text;
BEGIN
  IF v_last = '' OR v_first = '' OR p_birth_date IS NULL THEN
    RETURN NULL;
  END IF;

  -- Serialise first-time submissions of the same person so two simultaneous
  -- reports cannot create two resident rows.
  PERFORM pg_advisory_xact_lock(hashtextextended(lower(v_last || '|' || v_first || '|' || p_birth_date::text), 0));

  SELECT r.resident_id INTO v_id
  FROM   residents r
  WHERE  r.is_active
    AND  lower(r.last_name)  = lower(v_last)
    AND  lower(r.first_name) = lower(v_first)
    AND  r.birth_date        = p_birth_date
    AND  upper(left(coalesce(r.middle_name, ''), 1)) = coalesce(v_mid, '')
  ORDER  BY r.resident_id
  LIMIT  1;
  IF FOUND THEN
    RETURN v_id;
  END IF;

  SELECT count(*), min(r.resident_id) INTO v_n, v_id
  FROM   residents r
  WHERE  r.is_active
    AND  lower(r.last_name)  = lower(v_last)
    AND  lower(r.first_name) = lower(v_first)
    AND  r.birth_date        = p_birth_date;
  IF v_n = 1 THEN
    RETURN v_id;
  ELSIF v_n > 1 THEN
    RETURN NULL;
  END IF;

  -- New resident
  SELECT p.purok_id INTO v_purok FROM puroks p WHERE p.purok_id = p_purok_id;
  IF v_purok IS NULL THEN
    INSERT INTO puroks (purok_name, description, is_active)
    VALUES ('Unassigned', 'Residents registered from the public portal without a purok', false)
    ON CONFLICT (purok_name) DO NOTHING;
    SELECT p.purok_id INTO v_purok FROM puroks p WHERE p.purok_name = 'Unassigned';
  END IF;

  v_contact := CASE WHEN p_contact_no ~ '^[0-9+() -]{7,20}$' THEN p_contact_no END;

  BEGIN
    INSERT INTO residents (purok_id, first_name, middle_name, last_name, sex, birth_date,
                           contact_no, address_line, registered_via)
    VALUES (v_purok, v_first, v_mid, v_last, NULL, p_birth_date, v_contact, v_addr, 'portal')
    RETURNING resident_id INTO v_id;
  EXCEPTION WHEN check_violation THEN
    RETURN NULL;          -- implausible data: keep the concern, just do not register
  END;
  RETURN v_id;
END $$;

-- ---------------------------------------------------------------------
-- AUTH: credential lookup for login.php (role: agap_auth)
-- Matches either username or email so email-based login forms work.
-- PHP then runs password_verify() and calls sp_record_login().
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_auth_get_user(p_username text)
RETURNS TABLE (user_id integer, username text, full_name text, role text,
               password_hash text, is_active boolean, is_locked boolean, failed_attempts integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT u.user_id, u.username::text, u.full_name::text, u.role::text, u.password_hash, u.is_active,
         (u.locked_until IS NOT NULL AND u.locked_until > now()),
         u.failed_attempts::integer
  FROM   users u
  WHERE  lower(u.username) = lower(btrim(p_username))
     OR  lower(u.email)    = lower(btrim(p_username))
  LIMIT  1
$$;

-- (legacy public.get_login_account removed: login and settings both use fn_auth_get_user)

-- ---------------------------------------------------------------------
-- AUTH: resident portal identity check (role: agap_resident_auth)
-- Returns up to 2 rows so the caller can reject ambiguous matches.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_resident_login_lookup(p_last_name text, p_first_name text, p_birth_date date)
RETURNS TABLE (resident_id bigint, full_name text, purok_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT r.resident_id, (r.first_name || ' ' || r.last_name)::text, p.purok_name::text
  FROM   residents r JOIN puroks p ON p.purok_id = r.purok_id
  WHERE  r.is_active
    AND  lower(r.last_name)  = lower(btrim(p_last_name))
    AND  lower(r.first_name) = lower(btrim(p_first_name))
    AND  r.birth_date = p_birth_date
  LIMIT  2
$$;

-- ---------------------------------------------------------------------
-- RESIDENT SEARCH (paged). Matches the trigram index idx_res_fullname_trgm.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_search_residents(
  p_query    text    DEFAULT NULL,
  p_purok_id integer DEFAULT NULL,
  p_limit    integer DEFAULT 50,
  p_offset   integer DEFAULT 0)
RETURNS TABLE (resident_id bigint, full_name text, sex text, birth_date date, age integer,
               civil_status text, contact_no text, purok_id integer, purok_name text,
               is_pwd boolean, is_senior boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT r.resident_id,
         (r.last_name || ', ' || r.first_name || COALESCE(' ' || left(r.middle_name, 1) || '.', ''))::text,
         r.sex::text, r.birth_date,
         date_part('year', age(current_date, r.birth_date))::integer,
         r.civil_status::text, r.contact_no::text, r.purok_id, p.purok_name::text, r.is_pwd,
         (age(current_date, r.birth_date) >= interval '60 years')
  FROM   residents r
  JOIN   puroks p ON p.purok_id = r.purok_id
  WHERE  r.is_active
    AND (p_purok_id IS NULL OR r.purok_id = p_purok_id)
    AND (nullif(btrim(p_query), '') IS NULL
         OR lower(r.first_name || ' ' || r.last_name) LIKE '%' || lower(fn_escape_like(btrim(p_query))) || '%')
  ORDER  BY r.resident_id
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;

-- ---------------------------------------------------------------------
-- HEALTH REPORT FILTER BUILDER (internal helper).
-- Builds a WHERE fragment using ONLY the filters supplied, with positional
-- parameters $1..$7, so the planner can use the best index for each case.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_hr_where(
  p_resident_id bigint, p_purok_id integer, p_service_id integer, p_status text,
  p_date_from date, p_date_to date, p_search text)
RETURNS text LANGUAGE sql IMMUTABLE
AS $$
  SELECT concat_ws(' AND ',
    CASE WHEN p_resident_id IS NOT NULL THEN 'h.resident_id = $1' END,
    CASE WHEN p_purok_id    IS NOT NULL THEN 'h.purok_id = $2'    END,
    CASE WHEN p_service_id  IS NOT NULL THEN 'h.service_id = $3'  END,
    CASE WHEN p_status      IS NOT NULL THEN 'h.status = $4'      END,
    CASE WHEN p_date_from   IS NOT NULL THEN 'h.visit_date >= $5' END,
    CASE WHEN p_date_to     IS NOT NULL THEN 'h.visit_date <= $6' END,
    CASE WHEN nullif(btrim(p_search), '') IS NOT NULL
         THEN '(coalesce(h.chief_complaint, '''') || '' '' || coalesce(h.diagnosis, '''')) ILIKE $7' END)
$$;

-- ---------------------------------------------------------------------
-- HEALTH REPORT SEARCH (paged, newest first)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_search_health_reports(
  p_resident_id bigint  DEFAULT NULL,
  p_purok_id    integer DEFAULT NULL,
  p_service_id  integer DEFAULT NULL,
  p_status      text    DEFAULT NULL,
  p_date_from   date    DEFAULT NULL,
  p_date_to     date    DEFAULT NULL,
  p_search      text    DEFAULT NULL,
  p_limit       integer DEFAULT 50,
  p_offset      integer DEFAULT 0)
RETURNS TABLE (report_id bigint, resident_id bigint, resident_name text, purok_id integer, purok_name text,
               service_id integer, service_name text, visit_date date, visit_type text,
               chief_complaint text, diagnosis text, status text, recorded_by_name text, created_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
  v_where  text;
  v_pat    text;
  v_limit  integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 500);
  v_offset integer := GREATEST(COALESCE(p_offset, 0), 0);
BEGIN
  IF p_status IS NOT NULL AND p_status NOT IN ('Pending','In Progress','Completed','Referred','Cancelled') THEN
    RAISE EXCEPTION 'Invalid status filter: %', p_status USING ERRCODE = '22023';
  END IF;
  IF p_date_from IS NOT NULL AND p_date_to IS NOT NULL AND p_date_from > p_date_to THEN
    RAISE EXCEPTION 'date_from (%) is after date_to (%)', p_date_from, p_date_to USING ERRCODE = '22023';
  END IF;

  IF nullif(btrim(p_search), '') IS NOT NULL THEN
    v_pat := '%' || fn_escape_like(btrim(p_search)) || '%';
  END IF;

  v_where := fn_hr_where(p_resident_id, p_purok_id, p_service_id, p_status, p_date_from, p_date_to, p_search);
  IF v_where <> '' THEN v_where := ' WHERE ' || v_where; END IF;

  RETURN QUERY EXECUTE
    'SELECT h.report_id, h.resident_id,
            (r.last_name || '', '' || r.first_name)::text,
            h.purok_id, p.purok_name::text, h.service_id, s.service_name::text,
            h.visit_date, h.visit_type::text, h.chief_complaint::text, h.diagnosis::text,
            h.status::text, u.full_name::text, h.created_at
       FROM health_reports h
       JOIN residents       r ON r.resident_id = h.resident_id
       JOIN puroks          p ON p.purok_id    = h.purok_id
       JOIN health_services s ON s.service_id  = h.service_id
       JOIN users           u ON u.user_id     = h.recorded_by'
    || v_where ||
    ' ORDER BY h.report_id ASC LIMIT $8 OFFSET $9'
    USING p_resident_id, p_purok_id, p_service_id, p_status, p_date_from, p_date_to, v_pat, v_limit, v_offset;
END $$;

-- Row count for pagination (same filters; call only when the UI needs a total)
CREATE OR REPLACE FUNCTION fn_count_health_reports(
  p_resident_id bigint  DEFAULT NULL,
  p_purok_id    integer DEFAULT NULL,
  p_service_id  integer DEFAULT NULL,
  p_status      text    DEFAULT NULL,
  p_date_from   date    DEFAULT NULL,
  p_date_to     date    DEFAULT NULL,
  p_search      text    DEFAULT NULL)
RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_where text;
  v_pat   text;
  v_count bigint;
BEGIN
  IF p_status IS NOT NULL AND p_status NOT IN ('Pending','In Progress','Completed','Referred','Cancelled') THEN
    RAISE EXCEPTION 'Invalid status filter: %', p_status USING ERRCODE = '22023';
  END IF;
  IF nullif(btrim(p_search), '') IS NOT NULL THEN
    v_pat := '%' || fn_escape_like(btrim(p_search)) || '%';
  END IF;
  v_where := fn_hr_where(p_resident_id, p_purok_id, p_service_id, p_status, p_date_from, p_date_to, p_search);
  IF v_where <> '' THEN v_where := ' WHERE ' || v_where; END IF;

  EXECUTE 'SELECT count(*) FROM health_reports h' || v_where
    INTO v_count
    USING p_resident_id, p_purok_id, p_service_id, p_status, p_date_from, p_date_to, v_pat;
  RETURN v_count;
END $$;

-- ---------------------------------------------------------------------
-- SINGLE HEALTH REPORT (full detail)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_get_health_report(p_report_id bigint)
RETURNS TABLE (report_id bigint, resident_id bigint, resident_name text, sex text, birth_date date,
               purok_id integer, purok_name text, service_id integer, service_name text,
               visit_date date, visit_type text, chief_complaint text, diagnosis text,
               temperature_c numeric, bp_systolic integer, bp_diastolic integer,
               status text, remarks text, recorded_by integer, recorded_by_name text,
               completed_at timestamptz, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT h.report_id, h.resident_id, (r.last_name || ', ' || r.first_name)::text, r.sex::text, r.birth_date,
         h.purok_id, p.purok_name::text, h.service_id, s.service_name::text,
         h.visit_date, h.visit_type::text, h.chief_complaint::text, h.diagnosis::text,
         h.temperature_c, h.bp_systolic::integer, h.bp_diastolic::integer,
         h.status::text, h.remarks, h.recorded_by, u.full_name::text,
         h.completed_at, h.created_at, h.updated_at
  FROM   health_reports h
  JOIN   residents r       ON r.resident_id = h.resident_id
  JOIN   puroks p          ON p.purok_id    = h.purok_id
  JOIN   health_services s ON s.service_id  = h.service_id
  JOIN   users u           ON u.user_id     = h.recorded_by
  WHERE  h.report_id = p_report_id
$$;

-- ---------------------------------------------------------------------
-- DASHBOARD SUMMARY (single row)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_dashboard_summary()
RETURNS TABLE (total_residents bigint, total_reports bigint, reports_this_month bigint,
               open_reports bigint, low_stock_items bigint, expired_items_in_stock bigint,
               live_announcements bigint, active_staff bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT (SELECT count(*) FROM residents WHERE is_active),
         (SELECT count(*) FROM health_reports),
         (SELECT count(*) FROM health_reports WHERE visit_date >= date_trunc('month', current_date)::date),
         (SELECT count(*) FROM health_reports WHERE status IN ('Pending','In Progress')),
         (SELECT count(*) FROM inventory_items WHERE is_active AND current_stock <= reorder_level),
         (SELECT count(*) FROM inventory_items WHERE is_active AND expiry_date < current_date AND current_stock > 0),
         (SELECT count(*) FROM announcements
           WHERE is_published AND publish_at <= now() AND (expires_at IS NULL OR expires_at > now())),
         (SELECT count(*) FROM users WHERE is_active)
$$;

-- ---------------------------------------------------------------------
-- PUROK SUMMARY for a date range (default: last 30 days)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_purok_summary(
  p_date_from date DEFAULT (current_date - 30),
  p_date_to   date DEFAULT current_date)
RETURNS TABLE (purok_id integer, purok_name text, residents bigint, total_reports bigint,
               completed bigint, open_reports bigint, referred bigint, cancelled bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT p.purok_id, p.purok_name::text,
         COALESCE(rs.cnt, 0),
         COALESCE(h.total, 0), COALESCE(h.completed, 0), COALESCE(h.open_cnt, 0),
         COALESCE(h.referred, 0), COALESCE(h.cancelled, 0)
  FROM   puroks p
  LEFT   JOIN (SELECT purok_id, count(*) AS cnt FROM residents WHERE is_active GROUP BY purok_id) rs
         ON rs.purok_id = p.purok_id
  LEFT   JOIN (SELECT purok_id,
                      count(*)                                                AS total,
                      count(*) FILTER (WHERE status = 'Completed')            AS completed,
                      count(*) FILTER (WHERE status IN ('Pending','In Progress')) AS open_cnt,
                      count(*) FILTER (WHERE status = 'Referred')             AS referred,
                      count(*) FILTER (WHERE status = 'Cancelled')            AS cancelled
               FROM   health_reports
               WHERE  visit_date BETWEEN p_date_from AND p_date_to
               GROUP  BY purok_id) h
         ON h.purok_id = p.purok_id
  WHERE  p.is_active
  ORDER  BY p.purok_id
$$;

-- ---------------------------------------------------------------------
-- MONTHLY REPORT STATS for a year (12 rows, always)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_monthly_report_stats(p_year integer DEFAULT NULL)
RETURNS TABLE (month_no integer, month_name text, total bigint, completed bigint, open_reports bigint,
               referred bigint, cancelled bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT g.mo, to_char(make_date(yy.y, g.mo, 1), 'Mon')::text,
         a.total, a.completed, a.open_cnt, a.referred, a.cancelled
  FROM   (SELECT COALESCE(p_year, extract(year FROM current_date)::integer) AS y) yy
  CROSS  JOIN generate_series(1, 12) AS g(mo)
  CROSS  JOIN LATERAL (
           SELECT count(*)                                                  AS total,
                  count(*) FILTER (WHERE h.status = 'Completed')            AS completed,
                  count(*) FILTER (WHERE h.status IN ('Pending','In Progress')) AS open_cnt,
                  count(*) FILTER (WHERE h.status = 'Referred')             AS referred,
                  count(*) FILTER (WHERE h.status = 'Cancelled')            AS cancelled
           FROM   health_reports h
           WHERE  h.visit_date >= make_date(yy.y, g.mo, 1)
             AND  h.visit_date <  (make_date(yy.y, g.mo, 1) + interval '1 month')::date) a
  ORDER  BY g.mo
$$;

-- ---------------------------------------------------------------------
-- SERVICE UTILISATION
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_service_utilization(
  p_date_from date DEFAULT (current_date - 30),
  p_date_to   date DEFAULT current_date)
RETURNS TABLE (service_id integer, service_name text, category text, visits bigint, completed bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT s.service_id, s.service_name::text, s.category::text,
         count(h.report_id), count(h.report_id) FILTER (WHERE h.status = 'Completed')
  FROM   health_services s
  LEFT   JOIN health_reports h
         ON h.service_id = s.service_id AND h.visit_date BETWEEN p_date_from AND p_date_to
  GROUP  BY s.service_id, s.service_name, s.category
  ORDER  BY count(h.report_id) DESC, s.service_name
$$;

-- ---------------------------------------------------------------------
-- INVENTORY STOCK CHECK
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_inventory_stock_check(
  p_only_low boolean DEFAULT false,
  p_category text    DEFAULT NULL)
RETURNS TABLE (item_id integer, sku text, item_name text, category text, unit text,
               current_stock integer, reorder_level integer, stock_status text,
               expiry_date date, days_to_expiry integer, expiry_status text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT i.item_id, i.sku::text, i.item_name::text, i.category::text, i.unit::text,
         i.current_stock, i.reorder_level,
         CASE WHEN i.current_stock = 0                    THEN 'Out of Stock'
              WHEN i.current_stock <= i.reorder_level     THEN 'Low Stock'
              ELSE 'OK' END,
         i.expiry_date,
         (i.expiry_date - current_date)::integer,
         CASE WHEN i.expiry_date IS NULL                  THEN 'No Expiry'
              WHEN i.expiry_date < current_date           THEN 'Expired'
              WHEN i.expiry_date <= current_date + 90     THEN 'Expiring Soon'
              ELSE 'OK' END
  FROM   inventory_items i
  WHERE  i.is_active
    AND (NOT COALESCE(p_only_low, false) OR i.current_stock <= i.reorder_level)
    AND (p_category IS NULL OR i.category = p_category)
  ORDER  BY (i.current_stock::numeric / NULLIF(i.reorder_level, 0)) NULLS LAST, i.item_name
$$;

-- Scalar: can we dispense p_quantity of this item right now?
CREATE OR REPLACE FUNCTION fn_is_stock_sufficient(p_item_id integer, p_quantity integer)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT COALESCE(
    (SELECT i.is_active AND i.current_stock >= p_quantity
                        AND (i.expiry_date IS NULL OR i.expiry_date >= current_date)
     FROM inventory_items i WHERE i.item_id = p_item_id), false)
$$;

-- Item ledger (paged)
CREATE OR REPLACE FUNCTION fn_inventory_item_history(
  p_item_id integer, p_limit integer DEFAULT 100, p_offset integer DEFAULT 0)
RETURNS TABLE (txn_id bigint, txn_date timestamptz, txn_type text, quantity integer, stock_effect integer,
               performed_by_name text, report_id bigint, purok_name text, remarks text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT t.txn_id, t.txn_date, t.txn_type::text, t.quantity,
         CASE WHEN t.txn_type IN ('IN','RETURN') THEN t.quantity ELSE -t.quantity END,
         u.full_name::text, t.report_id, p.purok_name::text, t.remarks
  FROM   inventory_transactions t
  JOIN   users u ON u.user_id = t.performed_by
  LEFT   JOIN puroks p ON p.purok_id = t.purok_id
  WHERE  t.item_id = p_item_id
  ORDER  BY t.txn_date DESC, t.txn_id DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;

-- ---------------------------------------------------------------------
-- SERVICES + ANNOUNCEMENTS
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_list_services(p_only_active boolean DEFAULT true)
RETURNS TABLE (service_id integer, service_code text, service_name text, category text,
               description text, is_active boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT s.service_id, s.service_code::text, s.service_name::text, s.category::text, s.description, s.is_active
  FROM   health_services s
  WHERE  (NOT COALESCE(p_only_active, true) OR s.is_active)
  ORDER  BY s.category, s.service_name
$$;

-- Public (guest) view: only published, currently valid announcements
CREATE OR REPLACE FUNCTION fn_public_announcements(p_limit integer DEFAULT 20)
RETURNS TABLE (announcement_id integer, title text, body text, category text, publish_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT a.announcement_id, a.title::text, a.body, a.category::text, a.publish_at, a.expires_at
  FROM   announcements a
  WHERE  a.is_published AND a.publish_at <= now() AND (a.expires_at IS NULL OR a.expires_at > now())
  ORDER  BY a.publish_at DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 20), 1), 100)
$$;

-- Admin view: everything, paged
CREATE OR REPLACE FUNCTION fn_list_announcements_admin(p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
RETURNS TABLE (announcement_id integer, title text, body text, category text, is_published boolean,
               publish_at timestamptz, expires_at timestamptz, created_by_name text, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT a.announcement_id, a.title::text, a.body, a.category::text, a.is_published,
         a.publish_at, a.expires_at, u.full_name::text, a.updated_at
  FROM   announcements a JOIN users u ON u.user_id = a.created_by
  ORDER  BY a.created_at DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;

-- ---------------------------------------------------------------------
-- AUDIT TRAIL (admin only)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_audit_trail(
  p_table_name text    DEFAULT NULL,
  p_record_id  text    DEFAULT NULL,
  p_limit      integer DEFAULT 100)
RETURNS TABLE (audit_id bigint, changed_at timestamptz, table_name text, record_id text, action text,
               changed_by integer, old_data jsonb, new_data jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT a.audit_id, a.changed_at, a.table_name, a.record_id, a.action::text, a.changed_by, a.old_data, a.new_data
  FROM   audit_log a
  WHERE  (p_table_name IS NULL OR a.table_name = p_table_name)
    AND  (p_record_id  IS NULL OR a.record_id  = p_record_id)
  ORDER  BY a.changed_at DESC, a.audit_id DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)
$$;

-- ---------------------------------------------------------------------
-- CONCERNS (public portal)
-- ---------------------------------------------------------------------
-- Active puroks for the "Area" dropdown (role: agap_guest)
CREATE OR REPLACE FUNCTION fn_list_puroks()
RETURNS TABLE (purok_id integer, purok_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT p.purok_id, p.purok_name::text FROM puroks p WHERE p.is_active ORDER BY p.purok_id
$$;

-- Submit a concern (role: agap_guest). Validates again server-side, limits each
-- reporter to 5 concerns per day, and returns the reference number.
--   * middle INITIAL: one letter, or NULL (blank) when none / N/A
--   * contact number is required
--   * purok is optional, but then an exact address / landmark is required so
--     staff can work out the purok later (sp_assign_concern_purok)
-- Trigger trg_concern_reports_bi then links the report to the matching resident
-- or registers a new resident automatically (see fn_resolve_resident).
-- Call inside a transaction (pg_write) so a failover never double-writes.
DROP FUNCTION IF EXISTS fn_submit_concern(text, date, text, text, integer, text, bigint);
DROP FUNCTION IF EXISTS fn_submit_concern(text, text, text, date, text, text, integer, text, bigint);
CREATE OR REPLACE FUNCTION fn_submit_concern(
  p_last_name text, p_first_name text, p_middle_initial text, p_birth_date date, p_contact_no text,
  p_category text, p_purok_id integer, p_address_line text, p_description text, p_resident_id bigint DEFAULT NULL)
RETURNS TABLE (out_concern_id bigint, out_reference_no text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_id      bigint;
  v_last    text := btrim(coalesce(p_last_name, ''));
  v_first   text := btrim(coalesce(p_first_name, ''));
  v_mid     text := fn_clean_middle(p_middle_initial);
  v_contact text := btrim(coalesce(p_contact_no, ''));
  v_addr    text := nullif(btrim(coalesce(p_address_line, '')), '');
  v_name    text;
BEGIN
  IF v_last = '' OR v_first = '' THEN
    RAISE EXCEPTION 'First and last name are required' USING ERRCODE = '22023';
  END IF;
  IF v_contact !~ '^[0-9+() -]{7,20}$' THEN
    RAISE EXCEPTION 'A valid contact number is required' USING ERRCODE = '22023';
  END IF;
  IF p_purok_id IS NULL AND char_length(coalesce(v_addr, '')) < 5 THEN
    RAISE EXCEPTION 'Provide your purok or an exact address / landmark' USING ERRCODE = '22023';
  END IF;
  v_name := concat_ws(' ', v_first, CASE WHEN v_mid IS NOT NULL THEN v_mid || '.' END, v_last);

  IF (SELECT count(*) FROM concern_reports c
      WHERE  lower(c.reporter_name) = lower(v_name)
        AND  c.reporter_birth_date  = p_birth_date
        AND  c.created_at > now() - interval '1 day') >= 5 THEN
    RAISE EXCEPTION 'Too many concerns submitted today' USING ERRCODE = '54000';
  END IF;

  INSERT INTO concern_reports (reporter_name, reporter_last_name, reporter_first_name, reporter_middle_name,
                               reporter_birth_date, contact_no, category, purok_id, address_line,
                               resident_id, description)
  VALUES (v_name, v_last, v_first, v_mid,
          p_birth_date, v_contact, p_category, p_purok_id, v_addr, p_resident_id, btrim(p_description))
  RETURNING concern_id INTO v_id;

  RETURN QUERY SELECT v_id, ('CR-' || lpad(v_id::text, 6, '0'))::text;
END $$;

-- Track ONE report by reference number (role: agap_guest).
-- The reporter's birth date must match, so sequential reference numbers cannot
-- be used to browse other people's reports. Returns status info only: the
-- description and the reporter's name/contact are never exposed.
CREATE OR REPLACE FUNCTION fn_track_concern(p_reference_no text, p_birth_date date)
RETURNS TABLE (reference_no text, category text, purok_name text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.category::text, p.purok_name::text,
         c.status::text, c.public_note::text, c.created_at, c.updated_at
  FROM   concern_reports c LEFT JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  c.concern_id = CASE WHEN upper(btrim(p_reference_no)) ~ '^CR-[0-9]{1,12}$'
                             THEN substring(upper(btrim(p_reference_no)) from 4)::bigint END
    AND  c.reporter_birth_date = p_birth_date
$$;

-- A verified resident's own concerns (role: agap_resident_auth).
-- Matches the concern to the resident by resident_id, or by the same name + birth date.
CREATE OR REPLACE FUNCTION fn_my_concerns(p_resident_id bigint)
RETURNS TABLE (reference_no text, category text, purok_name text, description text,
               status text, public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.category::text, p.purok_name::text,
         c.description, c.status::text, c.public_note::text, c.created_at, c.updated_at
  FROM   residents r
  JOIN   concern_reports c
         ON  c.resident_id = r.resident_id
         OR (c.reporter_birth_date = r.birth_date
             AND lower(c.reporter_name) IN (
                   lower(r.first_name || ' ' || r.last_name),
                   lower(r.first_name || ' ' || COALESCE(r.middle_name || ' ', '') || r.last_name)))
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  r.resident_id = p_resident_id AND r.is_active
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  50
$$;

-- Staff work queue (health workers and admins), newest first, paged.
DROP FUNCTION IF EXISTS fn_list_concerns(text, integer, integer);
CREATE OR REPLACE FUNCTION fn_list_concerns(
  p_status text DEFAULT NULL, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
RETURNS TABLE (concern_id bigint, reference_no text, reporter_name text, reporter_birth_date date,
               contact_no text, category text, purok_name text, description text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz, reporter_address text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT c.concern_id, ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.reporter_name::text,
         c.reporter_birth_date, c.contact_no::text, c.category::text, p.purok_name::text,
         c.description, c.status::text, c.public_note::text, c.created_at, c.updated_at,
         c.address_line::text
  FROM   concern_reports c LEFT JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  p_status IS NULL OR c.status = p_status
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;

-- =====================================================================
-- GRANTS (least privilege)
-- =====================================================================
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agapbayan FROM PUBLIC;

-- login.php
GRANT EXECUTE ON FUNCTION fn_auth_get_user            TO agap_auth;
-- resident portal
GRANT EXECUTE ON FUNCTION fn_resident_login_lookup    TO agap_resident_auth;
GRANT EXECUTE ON FUNCTION fn_public_announcements     TO agap_resident_auth;
-- guest.php / public pages
GRANT EXECUTE ON FUNCTION fn_public_announcements     TO agap_guest;
GRANT EXECUTE ON FUNCTION fn_list_services            TO agap_guest;
GRANT EXECUTE ON FUNCTION fn_purok_summary            TO agap_guest;
GRANT EXECUTE ON FUNCTION fn_list_puroks              TO agap_guest;
GRANT EXECUTE ON FUNCTION fn_submit_concern           TO agap_guest;
GRANT EXECUTE ON FUNCTION fn_track_concern(text, date) TO agap_guest;
-- resident portal: a verified resident reads only their own concerns
GRANT EXECUTE ON FUNCTION fn_my_concerns              TO agap_resident_auth;
-- staff: concern work queue
GRANT EXECUTE ON FUNCTION fn_list_concerns            TO agap_health_worker;
-- health workers
GRANT EXECUTE ON FUNCTION fn_search_residents, fn_search_health_reports, fn_count_health_reports,
                          fn_get_health_report, fn_dashboard_summary, fn_purok_summary,
                          fn_monthly_report_stats, fn_service_utilization, fn_inventory_stock_check,
                          fn_is_stock_sufficient, fn_inventory_item_history, fn_list_services,
                          fn_public_announcements
      TO agap_health_worker;
-- admin: everything defined so far (+ audit trail and admin announcement list)
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agapbayan TO agap_admin;
-- internal helpers: only triggers / definer functions (running as agap_owner) call these
REVOKE EXECUTE ON FUNCTION fn_resolve_resident, fn_clean_middle FROM agap_admin;
-- (fn_escape_like and fn_hr_where are internal helpers: they run inside
--  SECURITY DEFINER functions as agap_owner, so callers need no grant.)

RESET ROLE;

-- Smoke tests (run as postgres/agap_owner)
-- SELECT * FROM agapbayan.fn_dashboard_summary();
-- SELECT * FROM agapbayan.fn_purok_summary();
-- SELECT * FROM agapbayan.fn_search_health_reports(p_status => 'Pending', p_limit => 5);
-- SELECT * FROM agapbayan.fn_inventory_stock_check(true);

-- #####################################################################
-- PART 5  |  PROCEDURES: write operations (CALL)
--          Idempotent (CREATE OR REPLACE).
-- #####################################################################
-- Idempotent (CREATE OR REPLACE).
--
-- Conventions
--  * p_actor  = user_id of the logged-in staff member (from the PHP session).
--               Every procedure checks that the actor is an ACTIVE user with
--               an allowed role, then stamps it into the audit trail.
--  * INOUT parameters return new ids. From PHP pass a typed NULL:
--        CALL sp_create_health_report(..., NULL::bigint)
--  * Procedures run inside the CALLER's transaction. Any RAISE EXCEPTION
--    aborts the statement and rolls back every change it made (all-or-nothing).
--    Wrap several CALLs in $pdo->beginTransaction() ... commit() to make a
--    multi-step operation atomic.
--  * SECURITY DEFINER + pinned search_path: app roles need no table rights.
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- Internal helper: verify the actor and record who is acting (for triggers)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_require_role(p_actor integer, VARIADIC p_roles text[])
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_role text;
BEGIN
  IF p_actor IS NULL THEN
    RAISE EXCEPTION 'Acting user id is required' USING ERRCODE = '28000';
  END IF;
  SELECT u.role INTO v_role FROM users u WHERE u.user_id = p_actor AND u.is_active;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'Acting user % does not exist or is inactive', p_actor USING ERRCODE = '28000';
  END IF;
  IF NOT (v_role = ANY (p_roles)) THEN
    RAISE EXCEPTION 'Role "%" is not permitted to perform this action', v_role USING ERRCODE = '42501';
  END IF;
  PERFORM set_config('agapbayan.actor', p_actor::text, true);   -- transaction-local
  RETURN v_role;
END $$;

-- =====================================================================
-- AUTH
-- =====================================================================
-- Called by login.php (role agap_auth) after password_verify().
-- 5 consecutive failures lock the account for 15 minutes.
CREATE OR REPLACE PROCEDURE sp_record_login(p_user_id integer, p_success boolean, p_ip inet DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  IF p_user_id IS NULL OR p_success IS NULL THEN
    RAISE EXCEPTION 'user id and success flag are required';
  END IF;
  IF p_success THEN
    UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = now(), last_login_ip = p_ip
    WHERE  user_id = p_user_id;
  ELSE
    UPDATE users
    SET    failed_attempts = failed_attempts + 1,
           locked_until    = CASE WHEN failed_attempts + 1 >= 5 THEN now() + interval '15 minutes' ELSE locked_until END
    WHERE  user_id = p_user_id;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id USING ERRCODE = 'P0002';
  END IF;
END $$;

-- Admin creates a staff account (PHP supplies a password_hash() value, never plaintext)
CREATE OR REPLACE PROCEDURE sp_create_user(
  p_actor integer, p_username text, p_password_hash text, p_full_name text, p_email text, p_role text,
  INOUT p_user_id integer DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  IF p_password_hash IS NULL OR p_password_hash !~ '^\$2[abxy]\$' THEN
    RAISE EXCEPTION 'password_hash must be a bcrypt hash (use PHP password_hash)';
  END IF;
  IF p_role NOT IN ('admin','health_worker') THEN
    RAISE EXCEPTION 'Invalid role: %', p_role;
  END IF;
  INSERT INTO users (username, password_hash, full_name, email, role)
  VALUES (btrim(p_username), p_password_hash, btrim(p_full_name), nullif(btrim(p_email), ''), p_role)
  RETURNING user_id INTO p_user_id;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'Username "%" or that email is already in use', p_username USING ERRCODE = '23505';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid user data: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- =====================================================================
-- RESIDENTS
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_resident(
  p_actor integer, p_purok_id integer, p_first_name text, p_middle_name text, p_last_name text,
  p_sex text, p_birth_date date, p_civil_status text DEFAULT 'Single', p_contact_no text DEFAULT NULL,
  p_address_line text DEFAULT NULL, p_is_pwd boolean DEFAULT false,
  INOUT p_resident_id bigint DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF NOT EXISTS (SELECT 1 FROM puroks WHERE purok_id = p_purok_id AND is_active) THEN
    RAISE EXCEPTION 'Purok % does not exist or is inactive', p_purok_id USING ERRCODE = '23503';
  END IF;
  IF nullif(btrim(p_first_name), '') IS NULL OR nullif(btrim(p_last_name), '') IS NULL THEN
    RAISE EXCEPTION 'First and last name are required';
  END IF;
  IF p_birth_date IS NULL OR p_birth_date > current_date THEN
    RAISE EXCEPTION 'Birth date is missing or in the future';
  END IF;

  INSERT INTO residents (purok_id, first_name, middle_name, last_name, sex, birth_date,
                         civil_status, contact_no, address_line, is_pwd)
  VALUES (p_purok_id, btrim(p_first_name), nullif(btrim(p_middle_name), ''), btrim(p_last_name),
          upper(p_sex), p_birth_date, COALESCE(p_civil_status, 'Single'),
          nullif(btrim(p_contact_no), ''), nullif(btrim(p_address_line), ''), COALESCE(p_is_pwd, false))
  RETURNING resident_id INTO p_resident_id;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid resident data: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Soft delete (history must be preserved): residents with reports are never hard-deleted
CREATE OR REPLACE PROCEDURE sp_deactivate_resident(p_actor integer, p_resident_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  UPDATE residents SET is_active = false WHERE resident_id = p_resident_id AND is_active;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Active resident % not found', p_resident_id USING ERRCODE = 'P0002';
  END IF;
END $$;

-- Admin or health worker edits a resident (full replace of the editable fields).
-- health_reports.purok_id is a visit-time snapshot, so old reports keep their purok.
CREATE OR REPLACE PROCEDURE sp_update_resident(
  p_actor integer, p_resident_id bigint, p_purok_id integer, p_first_name text, p_middle_name text,
  p_last_name text, p_sex text, p_birth_date date, p_civil_status text, p_contact_no text,
  p_address_line text, p_is_pwd boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF NOT EXISTS (SELECT 1 FROM puroks WHERE purok_id = p_purok_id AND is_active) THEN
    RAISE EXCEPTION 'Purok % does not exist or is inactive', p_purok_id USING ERRCODE = '23503';
  END IF;
  IF nullif(btrim(p_first_name), '') IS NULL OR nullif(btrim(p_last_name), '') IS NULL THEN
    RAISE EXCEPTION 'First and last name are required';
  END IF;
  IF p_birth_date IS NULL OR p_birth_date > current_date THEN
    RAISE EXCEPTION 'Birth date is missing or in the future';
  END IF;

  UPDATE residents
  SET    purok_id     = p_purok_id,
         first_name   = btrim(p_first_name),
         middle_name  = nullif(btrim(p_middle_name), ''),
         last_name    = btrim(p_last_name),
         sex          = upper(p_sex),
         birth_date   = p_birth_date,
         civil_status = COALESCE(p_civil_status, 'Single'),
         contact_no   = nullif(btrim(p_contact_no), ''),
         address_line = nullif(btrim(p_address_line), ''),
         is_pwd       = COALESCE(p_is_pwd, false)
  WHERE  resident_id = p_resident_id AND is_active;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Active resident % not found', p_resident_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid resident data: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Admin deactivates / reactivates a staff account (soft delete: audit history keeps its user).
-- Guards: an admin cannot deactivate their own account, and the last active admin is protected.
CREATE OR REPLACE PROCEDURE sp_set_user_active(p_actor integer, p_user_id integer, p_is_active boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_role text;
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  IF p_user_id IS NULL OR p_is_active IS NULL THEN
    RAISE EXCEPTION 'User id and active flag are required';
  END IF;
  IF NOT p_is_active AND p_user_id = p_actor THEN
    RAISE EXCEPTION 'You cannot deactivate your own account' USING ERRCODE = '42501';
  END IF;

  SELECT role INTO v_role FROM users WHERE user_id = p_user_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id USING ERRCODE = 'P0002';
  END IF;

  IF NOT p_is_active AND v_role = 'admin'
     AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND is_active AND user_id <> p_user_id) THEN
    RAISE EXCEPTION 'Cannot deactivate the last active admin' USING ERRCODE = '42501';
  END IF;

  UPDATE users
  SET    is_active       = p_is_active,
         failed_attempts = CASE WHEN p_is_active THEN 0    ELSE failed_attempts END,
         locked_until    = CASE WHEN p_is_active THEN NULL ELSE locked_until    END
  WHERE  user_id = p_user_id;
END $$;

-- =====================================================================
-- HEALTH REPORTS
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_health_report(
  p_actor integer, p_resident_id bigint, p_service_id integer, p_visit_date date,
  p_visit_type text, p_chief_complaint text, p_diagnosis text,
  p_temperature numeric, p_bp_systolic integer, p_bp_diastolic integer,
  p_status text DEFAULT 'Pending', p_remarks text DEFAULT NULL,
  INOUT p_report_id bigint DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_purok integer;
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');

  SELECT r.purok_id INTO v_purok FROM residents r WHERE r.resident_id = p_resident_id AND r.is_active;
  IF v_purok IS NULL THEN
    RAISE EXCEPTION 'Active resident % not found', p_resident_id USING ERRCODE = '23503';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM health_services WHERE service_id = p_service_id AND is_active) THEN
    RAISE EXCEPTION 'Service % does not exist or is inactive', p_service_id USING ERRCODE = '23503';
  END IF;
  IF p_visit_date IS NULL OR p_visit_date > current_date THEN
    RAISE EXCEPTION 'Visit date is required and cannot be in the future';
  END IF;
  IF nullif(btrim(p_chief_complaint), '') IS NULL THEN
    RAISE EXCEPTION 'Chief complaint is required';
  END IF;
  IF (p_bp_systolic IS NULL) <> (p_bp_diastolic IS NULL) THEN
    RAISE EXCEPTION 'Provide both systolic and diastolic blood pressure, or neither';
  END IF;
  IF p_bp_systolic IS NOT NULL AND p_bp_systolic <= p_bp_diastolic THEN
    RAISE EXCEPTION 'Systolic (%) must be greater than diastolic (%)', p_bp_systolic, p_bp_diastolic;
  END IF;
  IF p_temperature IS NOT NULL AND p_temperature NOT BETWEEN 30 AND 45 THEN
    RAISE EXCEPTION 'Temperature % C is outside the plausible range 30-45', p_temperature;
  END IF;

  INSERT INTO health_reports (resident_id, purok_id, service_id, recorded_by, visit_date, visit_type,
                              chief_complaint, diagnosis, temperature_c, bp_systolic, bp_diastolic, status, remarks)
  VALUES (p_resident_id, v_purok, p_service_id, p_actor, p_visit_date, COALESCE(p_visit_type, 'Walk-in'),
          btrim(p_chief_complaint), nullif(btrim(p_diagnosis), ''), p_temperature,
          p_bp_systolic, p_bp_diastolic, COALESCE(p_status, 'Pending'), nullif(btrim(p_remarks), ''))
  RETURNING report_id INTO p_report_id;
EXCEPTION
  WHEN foreign_key_violation THEN
    RAISE EXCEPTION 'Invalid reference in health report: %', SQLERRM USING ERRCODE = '23503';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Health report rejected by validation: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Partial update: NULL parameters keep the existing value.
-- Status transition rules are enforced by trigger trg_health_reports_biu.
CREATE OR REPLACE PROCEDURE sp_update_health_report(
  p_actor integer, p_report_id bigint,
  p_service_id integer DEFAULT NULL, p_visit_date date DEFAULT NULL, p_visit_type text DEFAULT NULL,
  p_chief_complaint text DEFAULT NULL, p_diagnosis text DEFAULT NULL, p_temperature numeric DEFAULT NULL,
  p_bp_systolic integer DEFAULT NULL, p_bp_diastolic integer DEFAULT NULL,
  p_status text DEFAULT NULL, p_remarks text DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_row health_reports%ROWTYPE;
  v_sys integer;
  v_dia integer;
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');

  SELECT * INTO v_row FROM health_reports WHERE report_id = p_report_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Health report % not found', p_report_id USING ERRCODE = 'P0002';
  END IF;

  IF p_service_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM health_services WHERE service_id = p_service_id AND is_active) THEN
    RAISE EXCEPTION 'Service % does not exist or is inactive', p_service_id USING ERRCODE = '23503';
  END IF;
  IF p_visit_date IS NOT NULL AND p_visit_date > current_date THEN
    RAISE EXCEPTION 'Visit date cannot be in the future';
  END IF;
  IF p_chief_complaint IS NOT NULL AND nullif(btrim(p_chief_complaint), '') IS NULL THEN
    RAISE EXCEPTION 'Chief complaint cannot be blank';
  END IF;
  IF p_temperature IS NOT NULL AND p_temperature NOT BETWEEN 30 AND 45 THEN
    RAISE EXCEPTION 'Temperature % C is outside the plausible range 30-45', p_temperature;
  END IF;

  v_sys := COALESCE(p_bp_systolic,  v_row.bp_systolic);
  v_dia := COALESCE(p_bp_diastolic, v_row.bp_diastolic);
  IF (v_sys IS NULL) <> (v_dia IS NULL) THEN
    RAISE EXCEPTION 'Provide both systolic and diastolic blood pressure, or neither';
  END IF;
  IF v_sys IS NOT NULL AND v_sys <= v_dia THEN
    RAISE EXCEPTION 'Systolic (%) must be greater than diastolic (%)', v_sys, v_dia;
  END IF;

  UPDATE health_reports
  SET service_id      = COALESCE(p_service_id, service_id),
      visit_date      = COALESCE(p_visit_date, visit_date),
      visit_type      = COALESCE(p_visit_type, visit_type),
      chief_complaint = COALESCE(nullif(btrim(p_chief_complaint), ''), chief_complaint),
      diagnosis       = COALESCE(nullif(btrim(p_diagnosis), ''), diagnosis),
      temperature_c   = COALESCE(p_temperature, temperature_c),
      bp_systolic     = v_sys,
      bp_diastolic    = v_dia,
      status          = COALESCE(p_status, status),
      remarks         = COALESCE(nullif(btrim(p_remarks), ''), remarks)
  WHERE report_id = p_report_id;
EXCEPTION
  WHEN foreign_key_violation THEN
    RAISE EXCEPTION 'Invalid reference in health report: %', SQLERRM USING ERRCODE = '23503';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Health report update rejected by validation: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Hard delete (admin only). Linked inventory transactions keep their ledger
-- rows with report_id set to NULL (ON DELETE SET NULL). Audit keeps old_data.
CREATE OR REPLACE PROCEDURE sp_delete_health_report(p_actor integer, p_report_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  DELETE FROM health_reports WHERE report_id = p_report_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Health report % not found', p_report_id USING ERRCODE = 'P0002';
  END IF;
END $$;

-- =====================================================================
-- HEALTH SERVICES
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_service(
  p_actor integer, p_code text, p_name text, p_category text, p_description text DEFAULT NULL,
  INOUT p_service_id integer DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  INSERT INTO health_services (service_code, service_name, category, description)
  VALUES (upper(btrim(p_code)), btrim(p_name), COALESCE(p_category, 'Other'), nullif(btrim(p_description), ''))
  RETURNING service_id INTO p_service_id;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'Service code or name already exists' USING ERRCODE = '23505';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid service data: %', SQLERRM USING ERRCODE = '23514';
END $$;

CREATE OR REPLACE PROCEDURE sp_update_service(
  p_actor integer, p_service_id integer, p_name text DEFAULT NULL, p_category text DEFAULT NULL,
  p_description text DEFAULT NULL, p_is_active boolean DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  UPDATE health_services
  SET service_name = COALESCE(nullif(btrim(p_name), ''), service_name),
      category     = COALESCE(p_category, category),
      description  = COALESCE(p_description, description),
      is_active    = COALESCE(p_is_active, is_active)
  WHERE service_id = p_service_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Service % not found', p_service_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'Another service already uses that name' USING ERRCODE = '23505';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid service data: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Deletes an unused service; deactivates one that already has reports.
CREATE OR REPLACE PROCEDURE sp_delete_service(p_actor integer, p_service_id integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  IF NOT EXISTS (SELECT 1 FROM health_services WHERE service_id = p_service_id) THEN
    RAISE EXCEPTION 'Service % not found', p_service_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM health_reports WHERE service_id = p_service_id) THEN
    UPDATE health_services SET is_active = false WHERE service_id = p_service_id;
    RAISE NOTICE 'Service % is referenced by health reports; it was deactivated instead of deleted', p_service_id;
  ELSE
    DELETE FROM health_services WHERE service_id = p_service_id;
  END IF;
END $$;

-- =====================================================================
-- ANNOUNCEMENTS
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_announcement(
  p_actor integer, p_title text, p_body text, p_category text DEFAULT 'General',
  p_is_published boolean DEFAULT false, p_publish_at timestamptz DEFAULT NULL, p_expires_at timestamptz DEFAULT NULL,
  INOUT p_announcement_id integer DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF nullif(btrim(p_title), '') IS NULL OR nullif(btrim(p_body), '') IS NULL THEN
    RAISE EXCEPTION 'Title and body are required';
  END IF;
  INSERT INTO announcements (title, body, category, is_published, publish_at, expires_at, created_by)
  VALUES (btrim(p_title), btrim(p_body), COALESCE(p_category, 'General'),
          COALESCE(p_is_published, false), p_publish_at, p_expires_at, p_actor)
  RETURNING announcement_id INTO p_announcement_id;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid announcement: %', SQLERRM USING ERRCODE = '23514';
END $$;

CREATE OR REPLACE PROCEDURE sp_update_announcement(
  p_actor integer, p_announcement_id integer, p_title text DEFAULT NULL, p_body text DEFAULT NULL,
  p_category text DEFAULT NULL, p_is_published boolean DEFAULT NULL,
  p_publish_at timestamptz DEFAULT NULL, p_expires_at timestamptz DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  UPDATE announcements
  SET title        = COALESCE(nullif(btrim(p_title), ''), title),
      body         = COALESCE(nullif(btrim(p_body), ''),  body),
      category     = COALESCE(p_category, category),
      is_published = COALESCE(p_is_published, is_published),
      publish_at   = COALESCE(p_publish_at, publish_at),
      expires_at   = COALESCE(p_expires_at, expires_at)
  WHERE announcement_id = p_announcement_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Announcement % not found', p_announcement_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid announcement: %', SQLERRM USING ERRCODE = '23514';
END $$;

CREATE OR REPLACE PROCEDURE sp_delete_announcement(p_actor integer, p_announcement_id integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  DELETE FROM announcements WHERE announcement_id = p_announcement_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Announcement % not found', p_announcement_id USING ERRCODE = 'P0002';
  END IF;
END $$;

-- =====================================================================
-- INVENTORY ITEMS  (stock levels change ONLY through transactions)
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_inventory_item(
  p_actor integer, p_sku text, p_name text, p_category text, p_unit text,
  p_reorder_level integer DEFAULT 10, p_expiry_date date DEFAULT NULL,
  INOUT p_item_id integer DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  INSERT INTO inventory_items (sku, item_name, category, unit, reorder_level, expiry_date)
  VALUES (upper(btrim(p_sku)), btrim(p_name), COALESCE(p_category, 'Other'), btrim(p_unit),
          COALESCE(p_reorder_level, 10), p_expiry_date)
  RETURNING item_id INTO p_item_id;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'SKU "%" already exists', p_sku USING ERRCODE = '23505';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid inventory item: %', SQLERRM USING ERRCODE = '23514';
  WHEN not_null_violation THEN
    RAISE EXCEPTION 'Missing required inventory field: %', SQLERRM USING ERRCODE = '23502';
END $$;

CREATE OR REPLACE PROCEDURE sp_update_inventory_item(
  p_actor integer, p_item_id integer, p_name text DEFAULT NULL, p_category text DEFAULT NULL,
  p_unit text DEFAULT NULL, p_reorder_level integer DEFAULT NULL, p_expiry_date date DEFAULT NULL,
  p_is_active boolean DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  UPDATE inventory_items
  SET item_name     = COALESCE(nullif(btrim(p_name), ''), item_name),
      category      = COALESCE(p_category, category),
      unit          = COALESCE(nullif(btrim(p_unit), ''), unit),
      reorder_level = COALESCE(p_reorder_level, reorder_level),
      expiry_date   = COALESCE(p_expiry_date, expiry_date),
      is_active     = COALESCE(p_is_active, is_active)
  WHERE item_id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Inventory item % not found', p_item_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid inventory item: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Deletes an item with no ledger history; otherwise deactivates it.
CREATE OR REPLACE PROCEDURE sp_delete_inventory_item(p_actor integer, p_item_id integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  IF NOT EXISTS (SELECT 1 FROM inventory_items WHERE item_id = p_item_id) THEN
    RAISE EXCEPTION 'Inventory item % not found', p_item_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM inventory_transactions WHERE item_id = p_item_id) THEN
    UPDATE inventory_items SET is_active = false WHERE item_id = p_item_id;
    RAISE NOTICE 'Item % has transaction history; it was deactivated instead of deleted', p_item_id;
  ELSE
    DELETE FROM inventory_items WHERE item_id = p_item_id;
  END IF;
END $$;

-- =====================================================================
-- INVENTORY TRANSACTIONS  (the trigger updates current_stock atomically)
-- =====================================================================
CREATE OR REPLACE PROCEDURE sp_create_inventory_txn(
  p_actor integer, p_item_id integer, p_txn_type text, p_quantity integer,
  p_report_id bigint DEFAULT NULL, p_purok_id integer DEFAULT NULL, p_remarks text DEFAULT NULL,
  INOUT p_txn_id bigint DEFAULT NULL, INOUT p_new_stock integer DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF p_txn_type IS NULL OR p_txn_type NOT IN ('IN','OUT','RETURN','DISPOSE') THEN
    RAISE EXCEPTION 'Invalid transaction type: % (use IN, OUT, RETURN or DISPOSE)', p_txn_type;
  END IF;
  IF p_quantity IS NULL OR p_quantity <= 0 THEN
    RAISE EXCEPTION 'Quantity must be a positive whole number';
  END IF;
  IF p_report_id IS NOT NULL AND p_txn_type <> 'OUT' THEN
    RAISE EXCEPTION 'Only OUT transactions may reference a health report';
  END IF;

  INSERT INTO inventory_transactions (item_id, txn_type, quantity, performed_by, report_id, purok_id, remarks)
  VALUES (p_item_id, p_txn_type, p_quantity, p_actor, p_report_id, p_purok_id, nullif(btrim(p_remarks), ''))
  RETURNING txn_id INTO p_txn_id;       -- triggers validate item + adjust stock here

  SELECT current_stock INTO p_new_stock FROM inventory_items WHERE item_id = p_item_id;
EXCEPTION
  WHEN foreign_key_violation THEN
    RAISE EXCEPTION 'Invalid item, report or purok reference: %', SQLERRM USING ERRCODE = '23503';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Inventory transaction rejected: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Correct a mistaken quantity/remark (admin). Trigger re-balances stock.
CREATE OR REPLACE PROCEDURE sp_update_inventory_txn(
  p_actor integer, p_txn_id bigint, p_quantity integer DEFAULT NULL, p_remarks text DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  IF p_quantity IS NOT NULL AND p_quantity <= 0 THEN
    RAISE EXCEPTION 'Quantity must be a positive whole number';
  END IF;
  UPDATE inventory_transactions
  SET quantity = COALESCE(p_quantity, quantity),
      remarks  = COALESCE(nullif(btrim(p_remarks), ''), remarks)
  WHERE txn_id = p_txn_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Inventory transaction % not found', p_txn_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Inventory transaction update rejected: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- Delete a transaction (admin): trigger reverses its effect on stock.
CREATE OR REPLACE PROCEDURE sp_delete_inventory_txn(p_actor integer, p_txn_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin');
  DELETE FROM inventory_transactions WHERE txn_id = p_txn_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Inventory transaction % not found', p_txn_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Cannot delete: reversing this transaction would make stock negative (%)', SQLERRM
      USING ERRCODE = '23514';
END $$;

-- ---------------------------------------------------------------------
-- Concerns: staff update the status (and an optional note the resident can see)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE sp_update_concern_status(
  p_actor integer, p_concern_id bigint, p_status text, p_public_note text DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  UPDATE concern_reports
  SET status      = p_status,
      public_note = COALESCE(nullif(btrim(p_public_note), ''), public_note),
      handled_by  = p_actor
  WHERE concern_id = p_concern_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Concern % not found', p_concern_id USING ERRCODE = 'P0002';
  END IF;
EXCEPTION
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid concern status: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- =====================================================================
-- GRANTS (least privilege)
-- =====================================================================
-- Staff place a concern (and a portal-registered resident still in the
-- "Unassigned" purok) into the correct purok, using the address the reporter gave.
CREATE OR REPLACE PROCEDURE sp_assign_concern_purok(p_actor integer, p_concern_id bigint, p_purok_id integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_res bigint;
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF NOT EXISTS (SELECT 1 FROM puroks WHERE purok_id = p_purok_id AND is_active) THEN
    RAISE EXCEPTION 'Purok % does not exist or is inactive', p_purok_id USING ERRCODE = '23503';
  END IF;
  UPDATE concern_reports SET purok_id = p_purok_id, handled_by = p_actor
  WHERE  concern_id = p_concern_id
  RETURNING resident_id INTO v_res;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Concern % not found', p_concern_id USING ERRCODE = 'P0002';
  END IF;
  UPDATE residents r SET purok_id = p_purok_id
  WHERE  r.resident_id = v_res AND r.registered_via = 'portal'
    AND  r.purok_id IN (SELECT purok_id FROM puroks WHERE purok_name = 'Unassigned');
END $$;

REVOKE ALL ON ALL PROCEDURES IN SCHEMA agapbayan FROM PUBLIC;
REVOKE ALL ON FUNCTION fn_require_role FROM PUBLIC;           -- internal helper only

GRANT EXECUTE ON PROCEDURE sp_record_login TO agap_auth;

GRANT EXECUTE ON PROCEDURE sp_create_resident, sp_update_resident, sp_create_health_report, sp_update_health_report,
                           sp_create_announcement, sp_update_announcement,
                           sp_create_inventory_item, sp_update_inventory_item, sp_create_inventory_txn,
                           sp_update_concern_status, sp_assign_concern_purok
      TO agap_health_worker;

GRANT EXECUTE ON ALL PROCEDURES IN SCHEMA agapbayan TO agap_admin;
-- guests and resident_auth intentionally receive NO procedure privileges.

-- ---------------------------------------------------------------------
-- Staff self-service (settings.php)
-- ---------------------------------------------------------------------
-- A staff member edits ONLY their own name/email.
CREATE OR REPLACE PROCEDURE sp_update_staff_profile(p_actor integer, p_full_name text, p_email text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  p_full_name := btrim(coalesce(p_full_name, ''));
  IF p_full_name = '' THEN
    RAISE EXCEPTION 'Full name is required' USING ERRCODE = '22023';
  END IF;
  UPDATE users
  SET    full_name = p_full_name,
         email     = nullif(btrim(coalesce(p_email, '')), '')
  WHERE  user_id = p_actor;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'That email address is already used by another account' USING ERRCODE = '23505';
  WHEN check_violation THEN
    RAISE EXCEPTION 'Invalid profile data: %', SQLERRM USING ERRCODE = '23514';
END $$;

-- PHP verifies the current password (password_verify) and passes the hash it
-- verified against (p_old_hash) plus the new bcrypt hash. The UPDATE only
-- succeeds if the stored hash is still p_old_hash, so a concurrent change
-- cannot be overwritten. Plaintext passwords never reach the database.
CREATE OR REPLACE PROCEDURE sp_change_staff_password(p_actor integer, p_old_hash text, p_new_hash text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  PERFORM fn_require_role(p_actor, 'admin', 'health_worker');
  IF p_old_hash IS NULL OR p_new_hash IS NULL OR p_new_hash !~ '^\$2[abxy]\$' THEN
    RAISE EXCEPTION 'new password must be supplied as a bcrypt hash (use PHP password_hash)';
  END IF;
  UPDATE users
  SET    password_hash = p_new_hash
  WHERE  user_id = p_actor AND is_active AND password_hash = p_old_hash;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Password was not changed; your credentials changed meanwhile. Please sign in again.'
      USING ERRCODE = '28P01';
  END IF;
END $$;

REVOKE ALL ON PROCEDURE sp_update_staff_profile, sp_change_staff_password FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE sp_update_staff_profile, sp_change_staff_password
      TO agap_health_worker, agap_admin;

RESET ROLE;

-- ---------------------------------------------------------------------
-- Example calls (PHP/psql). Replace ids with real values.
-- ---------------------------------------------------------------------
-- CALL agapbayan.sp_create_health_report(2, 100::bigint, 1, current_date, 'Walk-in', 'Fever', NULL,
--                                         38.2, 120, 80, 'Pending', NULL, NULL::bigint);
-- CALL agapbayan.sp_update_health_report(2, 1000001::bigint, p_status => 'Completed', p_diagnosis => 'Viral fever');
-- CALL agapbayan.sp_create_inventory_txn(2, 1, 'OUT', 10, NULL, 3, 'Dispensed', NULL::bigint, NULL::integer);
-- CALL agapbayan.sp_delete_health_report(1, 1000001::bigint);

-- #####################################################################
-- PART 6  |  TRIGGERS: audit, stock, status, timestamps
--          Functions use CREATE OR REPLACE; triggers are DROPped/CREATEd.
-- #####################################################################
-- Idempotent: functions use CREATE OR REPLACE; triggers are DROPped/CREATEd.
--
-- Trigger map
--   trg_<table>_updated_at   BEFORE UPDATE   keeps updated_at current
--   trg_<table>_audit        AFTER  I/U/D    writes audit_log (who/what/old/new)
--   trg_audit_log_immutable  BEFORE U/D      audit_log is append-only
--   trg_health_reports_biu   BEFORE I/U      purok snapshot, status rules, completed_at
--   trg_inventory_txn_validate BEFORE INSERT item active / not expired
--   trg_inventory_txn_stock  AFTER  I/U/D    atomic stock adjustment, no negative stock
--   trg_inventory_low_stock  AFTER  UPDATE   NOTIFY when an item crosses reorder level
--   trg_announcements_biu    BEFORE I/U      auto publish_at
--   trg_concern_reports_bi   BEFORE INSERT   clean name, link or auto-register the resident
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- =====================================================================
-- 1. Generic: updated_at
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_set_updated_at() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['puroks','users','residents','health_services','health_reports',
                           'inventory_items','inventory_transactions','announcements','concern_reports']
  LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS trg_%s_updated_at ON agapbayan.%I', t, t);
    EXECUTE format('CREATE TRIGGER trg_%s_updated_at BEFORE UPDATE ON agapbayan.%I
                    FOR EACH ROW EXECUTE FUNCTION agapbayan.trg_set_updated_at()', t, t);
  END LOOP;
END $$;

-- =====================================================================
-- 2. Generic: audit logging (INSERT / UPDATE / DELETE)
--    TG_ARGV[0] = name of the table's primary-key column.
--    Actor comes from the transaction-local setting 'agapbayan.actor'
--    (set by fn_require_role inside every stored procedure).
--    * password_hash is NEVER logged (only a password_changed flag).
--    * UPDATEs that change nothing meaningful (e.g. only updated_at, or
--      login counters on users) are skipped to keep the log useful.
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_audit_log() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
DECLARE
  v_pk    text    := TG_ARGV[0];
  v_noise text[]  := ARRAY['updated_at'];
  v_old   jsonb;
  v_new   jsonb;
  v_actor integer := nullif(current_setting('agapbayan.actor', true), '')::integer;
BEGIN
  IF TG_TABLE_NAME = 'users' THEN
    v_noise := v_noise || ARRAY['failed_attempts','locked_until','last_login_at','last_login_ip'];
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - 'password_hash';
    INSERT INTO audit_log (table_name, record_id, action, new_data, changed_by)
    VALUES (TG_TABLE_NAME, to_jsonb(NEW) ->> v_pk, 'INSERT', v_new, v_actor);

  ELSIF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD);
    v_new := to_jsonb(NEW);
    IF (v_old ->> 'password_hash') IS DISTINCT FROM (v_new ->> 'password_hash') THEN
      v_new := v_new || '{"password_changed": true}'::jsonb;      -- never log the hash itself
    END IF;
    v_old := v_old - 'password_hash';
    v_new := v_new - 'password_hash';
    IF (v_old - v_noise) = (v_new - v_noise) THEN
      RETURN NULL;                                   -- nothing worth logging
    END IF;
    INSERT INTO audit_log (table_name, record_id, action, old_data, new_data, changed_by)
    VALUES (TG_TABLE_NAME, to_jsonb(NEW) ->> v_pk, 'UPDATE', v_old, v_new, v_actor);

  ELSE  -- DELETE
    v_old := to_jsonb(OLD) - 'password_hash';
    INSERT INTO audit_log (table_name, record_id, action, old_data, changed_by)
    VALUES (TG_TABLE_NAME, to_jsonb(OLD) ->> v_pk, 'DELETE', v_old, v_actor);
  END IF;
  RETURN NULL;                                       -- AFTER trigger: return value ignored
END $$;

DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
        ('puroks','purok_id'), ('users','user_id'), ('residents','resident_id'),
        ('health_services','service_id'), ('health_reports','report_id'),
        ('inventory_items','item_id'), ('inventory_transactions','txn_id'),
        ('announcements','announcement_id'), ('concern_reports','concern_id')) AS v(tbl, pk)
  LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS trg_%s_audit ON agapbayan.%I', r.tbl, r.tbl);
    EXECUTE format('CREATE TRIGGER trg_%s_audit AFTER INSERT OR UPDATE OR DELETE ON agapbayan.%I
                    FOR EACH ROW EXECUTE FUNCTION agapbayan.trg_audit_log(%L)', r.tbl, r.tbl, r.pk);
  END LOOP;
END $$;

-- audit_log is append-only
CREATE OR REPLACE FUNCTION trg_audit_log_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP USING ERRCODE = '42501';
END $$;

DROP TRIGGER IF EXISTS trg_audit_log_immutable ON audit_log;
CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION trg_audit_log_immutable();

-- =====================================================================
-- 3. health_reports: purok snapshot, status workflow, completed_at
--    Allowed status changes:
--      Pending     -> In Progress | Completed | Referred | Cancelled
--      In Progress -> Completed | Referred | Cancelled | Pending
--      Completed   -> Referred            (cannot be reopened or cancelled)
--      Referred    -> Completed | In Progress
--      Cancelled   -> (terminal)
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_health_reports_biu() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
DECLARE
  v_purok integer;
BEGIN
  -- (a) keep purok_id = resident's purok at time of insert / resident change
  IF TG_OP = 'INSERT' OR NEW.resident_id IS DISTINCT FROM OLD.resident_id THEN
    SELECT purok_id INTO v_purok FROM residents WHERE resident_id = NEW.resident_id;
    IF v_purok IS NULL THEN
      RAISE EXCEPTION 'Resident % not found', NEW.resident_id USING ERRCODE = '23503';
    END IF;
    NEW.purok_id := v_purok;
  END IF;

  -- (b) status workflow
  IF TG_OP = 'UPDATE' AND NEW.status IS DISTINCT FROM OLD.status THEN
    IF OLD.status = 'Cancelled' THEN
      RAISE EXCEPTION 'Report % is Cancelled and cannot change status', OLD.report_id USING ERRCODE = '23514';
    ELSIF OLD.status = 'Completed' AND NEW.status IN ('Pending','In Progress','Cancelled') THEN
      RAISE EXCEPTION 'Completed report % cannot move back to %', OLD.report_id, NEW.status USING ERRCODE = '23514';
    END IF;
  END IF;

  -- (c) completed_at automation
  IF NEW.status = 'Completed' THEN
    NEW.completed_at := COALESCE(NEW.completed_at, now());
  ELSE
    NEW.completed_at := NULL;
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_health_reports_biu ON health_reports;
CREATE TRIGGER trg_health_reports_biu
  BEFORE INSERT OR UPDATE ON health_reports
  FOR EACH ROW EXECUTE FUNCTION trg_health_reports_biu();

-- =====================================================================
-- 4. Inventory: validation + automatic, race-safe stock updates
-- =====================================================================
CREATE OR REPLACE FUNCTION fn_txn_delta(p_type text, p_qty integer) RETURNS integer
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT CASE WHEN p_type IN ('IN','RETURN') THEN p_qty ELSE -p_qty END $$;

-- Atomic "UPDATE ... WHERE stock + delta >= 0": row-locks the item, so two
-- concurrent dispensing operations can never drive stock below zero.
CREATE OR REPLACE FUNCTION fn_apply_stock_delta(p_item_id integer, p_delta integer) RETURNS integer
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
DECLARE
  v_new integer;
BEGIN
  UPDATE inventory_items
  SET    current_stock = current_stock + p_delta
  WHERE  item_id = p_item_id AND current_stock + p_delta >= 0
  RETURNING current_stock INTO v_new;

  IF NOT FOUND THEN
    IF EXISTS (SELECT 1 FROM inventory_items WHERE item_id = p_item_id) THEN
      RAISE EXCEPTION 'Insufficient stock for item % (change of % would make stock negative)', p_item_id, p_delta
        USING ERRCODE = '23514';
    ELSE
      RAISE EXCEPTION 'Inventory item % not found', p_item_id USING ERRCODE = '23503';
    END IF;
  END IF;
  RETURN v_new;
END $$;

CREATE OR REPLACE FUNCTION trg_inventory_txn_validate() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
DECLARE
  v_active boolean;
  v_expiry date;
BEGIN
  SELECT is_active, expiry_date INTO v_active, v_expiry FROM inventory_items WHERE item_id = NEW.item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Inventory item % not found', NEW.item_id USING ERRCODE = '23503';
  END IF;
  IF NOT v_active THEN
    RAISE EXCEPTION 'Inventory item % is inactive', NEW.item_id USING ERRCODE = '23514';
  END IF;
  IF NEW.txn_type = 'OUT' AND v_expiry IS NOT NULL AND v_expiry < current_date THEN
    RAISE EXCEPTION 'Item % expired on %: it cannot be dispensed (use DISPOSE)', NEW.item_id, v_expiry
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_inventory_txn_validate ON inventory_transactions;
CREATE TRIGGER trg_inventory_txn_validate
  BEFORE INSERT ON inventory_transactions
  FOR EACH ROW EXECUTE FUNCTION trg_inventory_txn_validate();

CREATE OR REPLACE FUNCTION trg_inventory_txn_stock() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    PERFORM fn_apply_stock_delta(NEW.item_id, fn_txn_delta(NEW.txn_type, NEW.quantity));

  ELSIF TG_OP = 'DELETE' THEN
    PERFORM fn_apply_stock_delta(OLD.item_id, -fn_txn_delta(OLD.txn_type, OLD.quantity));

  ELSE  -- UPDATE: reverse the old effect, apply the new one
    IF NEW.item_id IS DISTINCT FROM OLD.item_id OR NEW.txn_type IS DISTINCT FROM OLD.txn_type
       OR NEW.quantity IS DISTINCT FROM OLD.quantity THEN
      PERFORM fn_apply_stock_delta(OLD.item_id, -fn_txn_delta(OLD.txn_type, OLD.quantity));
      PERFORM fn_apply_stock_delta(NEW.item_id,  fn_txn_delta(NEW.txn_type, NEW.quantity));
    END IF;
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_inventory_txn_stock ON inventory_transactions;
CREATE TRIGGER trg_inventory_txn_stock
  AFTER INSERT OR UPDATE OR DELETE ON inventory_transactions
  FOR EACH ROW EXECUTE FUNCTION trg_inventory_txn_stock();

-- Low-stock alert: PHP/worker can LISTEN agapbayan_low_stock
CREATE OR REPLACE FUNCTION trg_inventory_low_stock() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
BEGIN
  PERFORM pg_notify('agapbayan_low_stock',
           json_build_object('item_id', NEW.item_id, 'item_name', NEW.item_name,
                             'current_stock', NEW.current_stock, 'reorder_level', NEW.reorder_level)::text);
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_inventory_low_stock ON inventory_items;
CREATE TRIGGER trg_inventory_low_stock
  AFTER UPDATE OF current_stock ON inventory_items
  FOR EACH ROW
  WHEN (NEW.current_stock <= NEW.reorder_level AND OLD.current_stock > OLD.reorder_level)
  EXECUTE FUNCTION trg_inventory_low_stock();

-- =====================================================================
-- 5. announcements: publish_at automation
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_announcements_biu() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, pg_temp
AS $$
BEGIN
  IF NEW.is_published AND NEW.publish_at IS NULL THEN
    NEW.publish_at := now();
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_announcements_biu ON announcements;
CREATE TRIGGER trg_announcements_biu
  BEFORE INSERT OR UPDATE ON announcements
  FOR EACH ROW EXECUTE FUNCTION trg_announcements_biu();

-- =====================================================================
-- 5b. concern_reports: tidy the name and link / auto-register the resident
--     * trims the name parts, keeps the middle INITIAL (one letter) or NULL when blank / N/A
--     * rebuilds reporter_name = first [M.] last
--     * when no resident was supplied, fn_resolve_resident() finds the exact
--       match or creates a NEW resident (registered_via = 'portal')
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_concern_reports_bi() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, public, pg_temp
AS $$
BEGIN
  NEW.reporter_last_name   := nullif(btrim(coalesce(NEW.reporter_last_name,  '')), '');
  NEW.reporter_first_name  := nullif(btrim(coalesce(NEW.reporter_first_name, '')), '');
  NEW.reporter_middle_name := fn_clean_middle(NEW.reporter_middle_name);   -- one letter or NULL
  NEW.address_line         := nullif(btrim(coalesce(NEW.address_line, '')), '');

  IF NEW.reporter_last_name IS NOT NULL AND NEW.reporter_first_name IS NOT NULL THEN
    NEW.reporter_name := concat_ws(' ', NEW.reporter_first_name,
                                   CASE WHEN NEW.reporter_middle_name IS NOT NULL THEN NEW.reporter_middle_name || '.' END,
                                   NEW.reporter_last_name);
    IF NEW.resident_id IS NULL THEN
      NEW.resident_id := fn_resolve_resident(NEW.reporter_last_name, NEW.reporter_first_name,
                                             NEW.reporter_middle_name, NEW.reporter_birth_date,
                                             NEW.contact_no, NEW.purok_id, NEW.address_line);
    END IF;
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_concern_reports_bi ON concern_reports;
CREATE TRIGGER trg_concern_reports_bi
  BEFORE INSERT ON concern_reports
  FOR EACH ROW EXECUTE FUNCTION trg_concern_reports_bi();

-- =====================================================================
-- 6. Lock down trigger/helper functions (they are never called directly)
-- =====================================================================
REVOKE ALL ON FUNCTION trg_set_updated_at, trg_audit_log, trg_audit_log_immutable, trg_health_reports_biu,
                       trg_inventory_txn_validate, trg_inventory_txn_stock, trg_inventory_low_stock,
                       trg_announcements_biu, trg_concern_reports_bi, fn_txn_delta, fn_apply_stock_delta
  FROM PUBLIC;

-- =====================================================================
-- 7. OPTIONAL demo. Enable with  -v run_demo=1  (needs the seed data loaded)
-- =====================================================================
\if :{?run_demo}

--    Watch records change when triggers fire. Everything runs inside a
--    transaction that is ROLLED BACK, so no demo data remains.
BEGIN;

DO $$
DECLARE
  v_admin     integer;
  v_worker    integer;
  v_item      integer;
  v_stock0    integer;
  v_stock1    integer;
  v_txn       bigint;
  v_report    bigint;
  v_res       bigint;
  v_expired   integer;
BEGIN
  SELECT user_id INTO v_admin  FROM users WHERE role = 'admin'         ORDER BY user_id LIMIT 1;
  SELECT user_id INTO v_worker FROM users WHERE role = 'health_worker' ORDER BY user_id LIMIT 1;
  SELECT item_id, current_stock INTO v_item, v_stock0
    FROM inventory_items WHERE sku = 'MED-001';
  SELECT item_id INTO v_expired FROM inventory_items WHERE sku = 'MED-010';   -- seeded EXPIRED item
  SELECT resident_id INTO v_res FROM residents ORDER BY resident_id LIMIT 1;

  RAISE NOTICE '--- 1. Stock BEFORE dispensing 25 units: %', v_stock0;

  CALL sp_create_inventory_txn(v_worker, v_item, 'OUT', 25, NULL, 1, 'demo dispense', v_txn, v_stock1);
  RAISE NOTICE '--- 2. Txn % created. Stock AFTER (trigger updated it): %  (expected %)', v_txn, v_stock1, v_stock0 - 25;

  CALL sp_update_inventory_txn(v_admin, v_txn, 10, 'demo: corrected to 10');
  SELECT current_stock INTO v_stock1 FROM inventory_items WHERE item_id = v_item;
  RAISE NOTICE '--- 3. After correcting quantity 25 -> 10, stock = %  (expected %)', v_stock1, v_stock0 - 10;

  CALL sp_delete_inventory_txn(v_admin, v_txn);
  SELECT current_stock INTO v_stock1 FROM inventory_items WHERE item_id = v_item;
  RAISE NOTICE '--- 4. After deleting the txn, stock restored = %  (expected %)', v_stock1, v_stock0;

  -- Negative-stock protection
  BEGIN
    CALL sp_create_inventory_txn(v_worker, v_item, 'OUT', v_stock0 + 1000000, NULL, NULL, 'too much', v_txn, v_stock1);
    RAISE NOTICE 'ERROR: over-dispense was NOT blocked';
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE '--- 5. Over-dispense correctly blocked: %', SQLERRM;
  END;

  -- Expired-item protection
  BEGIN
    CALL sp_create_inventory_txn(v_worker, v_expired, 'OUT', 1, NULL, NULL, 'expired', v_txn, v_stock1);
    RAISE NOTICE 'ERROR: expired item was NOT blocked';
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE '--- 6. Expired item correctly blocked: %', SQLERRM;
  END;

  -- Status workflow + completed_at automation
  CALL sp_create_health_report(v_worker, v_res, 1, current_date, 'Walk-in', 'Fever demo', NULL,
                               38.1, 120, 80, 'Pending', NULL, v_report);
  CALL sp_update_health_report(v_worker, v_report, p_diagnosis => 'Viral fever', p_status => 'Completed');
  RAISE NOTICE '--- 7. Report % completed; completed_at auto-set: %', v_report,
               (SELECT completed_at IS NOT NULL FROM health_reports WHERE report_id = v_report);

  BEGIN
    CALL sp_update_health_report(v_worker, v_report, p_status => 'Pending');
    RAISE NOTICE 'ERROR: reopening a Completed report was NOT blocked';
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE '--- 8. Reopening Completed report correctly blocked: %', SQLERRM;
  END;

  -- Role check: a health worker may not delete reports
  BEGIN
    CALL sp_delete_health_report(v_worker, v_report);
    RAISE NOTICE 'ERROR: health_worker delete was NOT blocked';
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE '--- 9. Non-admin delete correctly blocked: %', SQLERRM;
  END;

  CALL sp_delete_health_report(v_admin, v_report);
  RAISE NOTICE '--- 10. Admin deleted report % (old row preserved in audit_log)', v_report;
END $$;

-- Audit trail produced by the steps above (newest first)
SELECT audit_id, table_name, record_id, action, changed_by,
       left(COALESCE(new_data, old_data)::text, 90) AS data_preview
FROM   audit_log
ORDER  BY audit_id DESC
LIMIT  12;

-- Append-only protection (expect an error)
-- DELETE FROM audit_log;   -- ERROR: audit_log is append-only (DELETE blocked)

ROLLBACK;     -- demo leaves no data behind (identity sequences still advance; harmless)

\endif

RESET ROLE;

-- Final check: list all triggers
SELECT event_object_table AS table_name, trigger_name, action_timing, string_agg(event_manipulation, ' OR ' ORDER BY event_manipulation) AS events
FROM   information_schema.triggers
WHERE  trigger_schema = 'agapbayan'
GROUP  BY event_object_table, trigger_name, action_timing
ORDER  BY 1, 2;

-- #####################################################################
-- ONLINE CONCERNS: save sex, and one number for the resident and the health report
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

ALTER TABLE concern_reports ADD COLUMN IF NOT EXISTS report_id bigint
  REFERENCES health_reports (report_id) ON UPDATE CASCADE ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_cr_report ON concern_reports (report_id);

-- Creates (or links) the health report of one concern
CREATE OR REPLACE FUNCTION fn_concern_to_report(p_concern_id bigint) RETURNS void
LANGUAGE plpgsql SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  c          concern_reports%ROWTYPE;
  v_report   bigint;
  v_service  integer;
  v_user     integer;
BEGIN
  SELECT * INTO c FROM concern_reports WHERE concern_id = p_concern_id;
  IF c.report_id IS NOT NULL OR c.resident_id IS NULL THEN RETURN; END IF;

  -- a report made by the earlier version of this script: link it, do not duplicate
  SELECT h.report_id INTO v_report FROM health_reports h
  WHERE  h.resident_id = c.resident_id
    AND  h.remarks = 'Submitted online (CR-' || lpad(c.concern_id::text, 6, '0') || ')'
  LIMIT  1;

  IF v_report IS NULL THEN
    SELECT service_id INTO v_service FROM health_services WHERE is_active
    ORDER BY (service_code = 'CONSULT') DESC, service_id LIMIT 1;
    SELECT user_id INTO v_user FROM users WHERE is_active
    ORDER BY (role = 'admin') DESC, user_id LIMIT 1;
    IF v_service IS NULL OR v_user IS NULL THEN RETURN; END IF;

    INSERT INTO health_reports (resident_id, purok_id, service_id, recorded_by, visit_date,
                                chief_complaint, status, remarks)
    SELECT r.resident_id, r.purok_id, v_service, v_user, LEAST(c.created_at::date, current_date),
           left(c.category || ' - ' || c.description, 200), 'Pending',
           concat_ws('. ', 'Submitted online', 'Contact: ' || c.contact_no, 'Address: ' || c.address_line)
    FROM   residents r WHERE r.resident_id = c.resident_id
    RETURNING report_id INTO v_report;
  END IF;

  UPDATE concern_reports SET report_id = v_report WHERE concern_id = p_concern_id;
END $$;

CREATE OR REPLACE FUNCTION trg_concern_reports_ai() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_sex text := current_setting('agapbayan.sex', true);   -- set by guest.php
BEGIN
  IF v_sex IN ('M', 'F') THEN
    UPDATE residents SET sex = v_sex WHERE resident_id = NEW.resident_id AND sex IS NULL;
  END IF;
  -- civil status applies to a resident registered by this submission (never overwrites saved records)
  IF current_setting('agapbayan.civil', true) IN ('Single', 'Married', 'Widowed', 'Separated') THEN
    UPDATE residents SET civil_status = current_setting('agapbayan.civil', true)
    WHERE  resident_id = NEW.resident_id AND registered_via = 'portal' AND created_at = now();
  END IF;
  PERFORM fn_concern_to_report(NEW.concern_id);
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_concern_reports_ai ON concern_reports;
CREATE TRIGGER trg_concern_reports_ai
  AFTER INSERT ON concern_reports
  FOR EACH ROW EXECUTE FUNCTION trg_concern_reports_ai();

REVOKE ALL ON FUNCTION fn_concern_to_report(bigint), trg_concern_reports_ai() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_submit_concern(
  p_last_name text, p_first_name text, p_middle_initial text, p_birth_date date, p_contact_no text,
  p_category text, p_purok_id integer, p_address_line text, p_description text, p_resident_id bigint DEFAULT NULL)
RETURNS TABLE (out_concern_id bigint, out_reference_no text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_id      bigint;
  v_last    text := btrim(coalesce(p_last_name, ''));
  v_first   text := btrim(coalesce(p_first_name, ''));
  v_mid     text := fn_clean_middle(p_middle_initial);
  v_contact text := btrim(coalesce(p_contact_no, ''));
  v_addr    text := nullif(btrim(coalesce(p_address_line, '')), '');
  v_name    text;
  v_report  bigint;
BEGIN
  IF v_last = '' OR v_first = '' THEN
    RAISE EXCEPTION 'First and last name are required' USING ERRCODE = '22023';
  END IF;
  IF v_contact !~ '^[0-9+() -]{7,20}$' THEN
    RAISE EXCEPTION 'A valid contact number is required' USING ERRCODE = '22023';
  END IF;
  IF p_purok_id IS NULL AND char_length(coalesce(v_addr, '')) < 5 THEN
    RAISE EXCEPTION 'Provide your purok or an exact address / landmark' USING ERRCODE = '22023';
  END IF;
  v_name := concat_ws(' ', v_first, CASE WHEN v_mid IS NOT NULL THEN v_mid || '.' END, v_last);

  IF (SELECT count(*) FROM concern_reports c
      WHERE  lower(c.reporter_name) = lower(v_name)
        AND  c.reporter_birth_date  = p_birth_date
        AND  c.created_at > now() - interval '1 day') >= 5 THEN
    RAISE EXCEPTION 'Too many concerns submitted today' USING ERRCODE = '54000';
  END IF;

  INSERT INTO concern_reports (reporter_name, reporter_last_name, reporter_first_name, reporter_middle_name,
                               reporter_birth_date, contact_no, category, purok_id, address_line,
                               resident_id, description)
  VALUES (v_name, v_last, v_first, v_mid,
          p_birth_date, v_contact, p_category, p_purok_id, v_addr, p_resident_id, btrim(p_description))
  RETURNING concern_id INTO v_id;

  -- the AFTER INSERT trigger has made the health report by now
  SELECT c.report_id INTO v_report FROM concern_reports c WHERE c.concern_id = v_id;
  RETURN QUERY SELECT v_id, COALESCE('#' || v_report, 'CR-' || lpad(v_id::text, 6, '0'));
END $$;

-- Guests identify a report by reference number + last and first name (no birthday).
-- Works for resident-submitted concerns AND for health reports entered by staff:
-- a staff report matches the resident's own name; a concern also matches the name typed in the form.
DROP FUNCTION IF EXISTS fn_track_concern(text, date);
CREATE OR REPLACE FUNCTION fn_track_concern(p_reference_no text, p_last_name text, p_first_name text)
RETURNS TABLE (reference_no text, category text, purok_name text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  WITH ref AS (
    SELECT CASE
             WHEN btrim(p_reference_no) ~ '^#?[0-9]{1,12}$'
               THEN ltrim(btrim(p_reference_no), '#')::bigint
             WHEN upper(btrim(p_reference_no)) ~ '^CR-[0-9]{1,12}$'     -- numbers given out earlier
               THEN (SELECT c0.report_id FROM concern_reports c0
                     WHERE c0.concern_id = substring(upper(btrim(p_reference_no)) from 4)::bigint)
           END AS report_id,
           CASE WHEN upper(btrim(p_reference_no)) ~ '^CR-[0-9]{1,12}$'
                THEN substring(upper(btrim(p_reference_no)) from 4)::bigint END AS concern_id
  )
  -- 1) anything that has a health report (staff-entered or created from a concern)
  SELECT ('#' || h.report_id)::text,
         COALESCE(c.category, s.service_name)::text,
         COALESCE(p.purok_name, hp.purok_name)::text,
         CASE h.status WHEN 'Pending' THEN 'Received' WHEN 'In Progress' THEN 'Under Review'
                       WHEN 'Completed' THEN 'Resolved' WHEN 'Referred' THEN 'Resolved'
                       WHEN 'Cancelled' THEN 'Closed' ELSE h.status::text END,
         c.public_note::text,
         COALESCE(c.created_at, h.created_at),
         GREATEST(c.updated_at, h.updated_at)
  FROM   ref
  JOIN   health_reports h        ON h.report_id = ref.report_id
  JOIN   residents r             ON r.resident_id = h.resident_id
  JOIN   health_services s       ON s.service_id = h.service_id
  LEFT   JOIN concern_reports c  ON c.report_id = h.report_id
  LEFT   JOIN puroks p           ON p.purok_id = c.purok_id
  LEFT   JOIN puroks hp          ON hp.purok_id = h.purok_id
  WHERE  (lower(btrim(r.last_name)) = lower(btrim(p_last_name)) AND lower(btrim(r.first_name)) = lower(btrim(p_first_name)))
     OR  (lower(btrim(c.reporter_last_name)) = lower(btrim(p_last_name)) AND lower(btrim(c.reporter_first_name)) = lower(btrim(p_first_name)))
  UNION ALL
  -- 2) concerns that have no health report (yet)
  SELECT ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.category::text, p.purok_name::text,
         c.status::text, c.public_note::text, c.created_at, c.updated_at
  FROM   ref
  JOIN   concern_reports c ON c.concern_id = ref.concern_id AND c.report_id IS NULL
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  lower(btrim(c.reporter_last_name))  = lower(btrim(p_last_name))
    AND  lower(btrim(c.reporter_first_name)) = lower(btrim(p_first_name))
$$;
GRANT EXECUTE ON FUNCTION fn_track_concern(text, text, text) TO agap_guest;

CREATE OR REPLACE FUNCTION fn_my_concerns(p_resident_id bigint)
RETURNS TABLE (reference_no text, category text, purok_name text, description text,
               status text, public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT COALESCE('#' || c.report_id, 'CR-' || lpad(c.concern_id::text, 6, '0')), c.category::text, p.purok_name::text,
         c.description, CASE h.status WHEN 'Pending' THEN 'Received' WHEN 'In Progress' THEN 'Under Review'
                       WHEN 'Completed' THEN 'Resolved' WHEN 'Referred' THEN 'Resolved'
                       WHEN 'Cancelled' THEN 'Closed' ELSE c.status::text END, c.public_note::text, c.created_at, GREATEST(c.updated_at, h.updated_at)
  FROM   residents r
  JOIN   concern_reports c
         ON  c.resident_id = r.resident_id
         OR (c.reporter_birth_date = r.birth_date
             AND lower(c.reporter_name) IN (
                   lower(r.first_name || ' ' || r.last_name),
                   lower(r.first_name || ' ' || COALESCE(r.middle_name || ' ', '') || r.last_name)))
  LEFT JOIN health_reports h ON h.report_id = c.report_id
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  r.resident_id = p_resident_id AND r.is_active
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  50
$$;

-- Concerns sent before this change
UPDATE concern_reports
SET    resident_id = fn_resolve_resident(reporter_last_name, reporter_first_name, reporter_middle_name,
                                         reporter_birth_date, contact_no, purok_id, address_line)
WHERE  resident_id IS NULL AND reporter_last_name IS NOT NULL AND reporter_first_name IS NOT NULL;
SELECT fn_concern_to_report(concern_id) FROM concern_reports ORDER BY concern_id;

RESET ROLE;


-- #####################################################################
-- RESIDENT EDITING: load one resident for the Edit form
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

CREATE OR REPLACE FUNCTION fn_get_resident(p_resident_id bigint)
RETURNS TABLE (resident_id bigint, purok_id integer, first_name text, middle_name text, last_name text,
               sex text, birth_date date, civil_status text, contact_no text, address_line text, is_pwd boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT r.resident_id, r.purok_id, r.first_name::text, r.middle_name::text, r.last_name::text,
         r.sex::text, r.birth_date, r.civil_status::text, r.contact_no::text, r.address_line::text, r.is_pwd
  FROM   residents r
  WHERE  r.resident_id = p_resident_id AND r.is_active
$$;

REVOKE ALL ON FUNCTION fn_get_resident(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_get_resident(bigint) TO agap_health_worker, agap_admin;

RESET ROLE;


-- #####################################################################
-- STAFF LIST + CONCERNS REVIEW PAGE
--   * fn_list_users(): staff list for the Admin Console (never returns password hashes)
--   * fn_list_concerns(): now also returns purok_id, the linked health report id and its status
--   * fn_list_puroks(): readable by staff (concerns.php purok dropdown)
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

CREATE OR REPLACE FUNCTION fn_list_users()
RETURNS TABLE (user_id integer, username text, full_name text, email text, role text, is_active boolean,
               locked_until timestamptz, last_login_at timestamptz, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT u.user_id, u.username::text, u.full_name::text, u.email::text, u.role::text, u.is_active,
         u.locked_until, u.last_login_at, u.created_at
  FROM   users u
  ORDER  BY u.is_active DESC, u.role, lower(u.full_name)
$$;
REVOKE ALL ON FUNCTION fn_list_users() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_list_users() TO agap_admin;

DROP FUNCTION IF EXISTS fn_list_concerns(text, integer, integer);
CREATE OR REPLACE FUNCTION fn_list_concerns(
  p_status text DEFAULT NULL, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
RETURNS TABLE (concern_id bigint, reference_no text, reporter_name text, reporter_birth_date date,
               contact_no text, category text, purok_id integer, purok_name text, description text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz, reporter_address text,
               report_id bigint, report_status text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT c.concern_id, ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.reporter_name::text,
         c.reporter_birth_date, c.contact_no::text, c.category::text, c.purok_id, p.purok_name::text,
         c.description, c.status::text, c.public_note::text, c.created_at, c.updated_at,
         c.address_line::text, c.report_id, h.status::text
  FROM   concern_reports c
  LEFT   JOIN puroks p         ON p.purok_id = c.purok_id
  LEFT   JOIN health_reports h ON h.report_id = c.report_id
  WHERE  p_status IS NULL OR c.status = p_status
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;
REVOKE ALL ON FUNCTION fn_list_concerns(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_list_concerns(text, integer, integer) TO agap_health_worker, agap_admin;

GRANT EXECUTE ON FUNCTION fn_list_puroks() TO agap_health_worker, agap_admin;

RESET ROLE;