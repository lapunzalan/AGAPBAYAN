-- =====================================================================
-- AGAPBAYAN  |  02_schema.sql  |  Tables, keys, CHECK constraints
-- RUN AS : psql -U postgres -d agapbayan -f 02_schema.sql
-- Idempotent: CREATE ... IF NOT EXISTS everywhere.
-- Objects are owned by agap_owner (NOT a superuser).
-- =====================================================================
\set ON_ERROR_STOP on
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
-- health_reports : MAIN HIGH-VOLUME TRANSACTIONAL TABLE (1M+ rows, see 03)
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
--   current_stock is maintained ONLY by the trigger in 07_triggers.sql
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
-- audit_log : append-only change history (filled by triggers, see 07)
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
-- Table documentation
-- ---------------------------------------------------------------------
COMMENT ON TABLE health_reports          IS 'High-volume health visit records (1M+ rows seeded in 03).';
COMMENT ON COLUMN health_reports.purok_id IS 'Snapshot of resident purok at time of visit; set by trigger.';
COMMENT ON TABLE inventory_items         IS 'current_stock is maintained by trigger trg_inventory_txn_stock only.';
COMMENT ON TABLE inventory_transactions  IS 'IN/RETURN add stock, OUT/DISPOSE remove stock.';
COMMENT ON TABLE audit_log               IS 'Append-only. UPDATE/DELETE are blocked by trigger.';

-- ---------------------------------------------------------------------
-- Lock down: no PUBLIC access to anything. App roles have no table grants.
-- ---------------------------------------------------------------------
REVOKE ALL ON ALL TABLES    IN SCHEMA agapbayan FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA agapbayan FROM PUBLIC;

RESET ROLE;

SELECT table_name FROM information_schema.tables
WHERE table_schema = 'agapbayan' ORDER BY table_name;
