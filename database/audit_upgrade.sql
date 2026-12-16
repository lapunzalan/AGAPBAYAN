-- =====================================================================
-- AGAPBAYAN | audit_upgrade.sql
-- Upgrades an EXISTING database's audit log (same content as PART 8 of database.sql).
-- Safe to run more than once:
--     psql -U postgres -d agapbayan -f audit_upgrade.sql
-- Fresh installs do not need this file: database.sql already contains it.
-- =====================================================================
\set ON_ERROR_STOP on

-- #####################################################################
-- PART 8  |  AUDIT LOG UPGRADE: readable, complete, searchable
-- #####################################################################
-- What this adds (safe to run again):
--   * audit_log gets readable columns that are SAVED with every entry:
--       category, summary (a plain sentence), changed_fields,
--       actor_name, actor_role (snapshot, so history survives renames),
--       client_ip (sign-ins).
--   * Sign-ins, failed sign-ins, lock-outs and sign-outs are now recorded
--     (sp_record_login is extended; sp_record_logout is new).
--   * trg_audit_log writes the sentence + actor for every change on every
--     tab (health reports, residents, stock, services, announcements,
--     concerns, staff accounts, puroks).
--   * fn_audit_log()   : filter by area / action / person / dates / keyword,
--                        with paging and a total count (admin only).
--   * fn_audit_stats() : the four summary numbers on the Audit Log tab.
--   * Old entries are filled in once (derived columns only; the original
--     old_data / new_data are never touched).
-- Non-ASCII characters are built with chr() so the file is safe in any
-- psql client encoding.
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- 8.1  Columns, wider action list, indexes
-- ---------------------------------------------------------------------
ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS category       text,
  ADD COLUMN IF NOT EXISTS summary        text,
  ADD COLUMN IF NOT EXISTS changed_fields text[],
  ADD COLUMN IF NOT EXISTS actor_name     text,
  ADD COLUMN IF NOT EXISTS actor_role     text,
  ADD COLUMN IF NOT EXISTS client_ip      inet;

ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS ck_audit_action;
ALTER TABLE audit_log ADD  CONSTRAINT ck_audit_action
  CHECK (action IN ('INSERT','UPDATE','DELETE','LOGIN','LOGOUT','FAILED'));

CREATE INDEX IF NOT EXISTS idx_audit_category_when ON audit_log (category, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor_when    ON audit_log (changed_by, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action_when   ON audit_log (action, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_summary_trgm  ON audit_log USING gin (summary gin_trgm_ops);

COMMENT ON COLUMN audit_log.category IS 'Area of the app: Health Reports, Residents, Medicine & Supplies, ... Sign-ins.';
COMMENT ON COLUMN audit_log.summary  IS 'Plain-language sentence describing the change (written by trg_audit_log / sp_record_login).';

-- ---------------------------------------------------------------------
-- 8.2  Helpers that turn raw rows into readable text
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_audit_category(p_table text, p_action text DEFAULT NULL)
RETURNS text LANGUAGE sql IMMUTABLE
AS $$
  SELECT CASE
    WHEN p_action IN ('LOGIN','LOGOUT','FAILED')                  THEN 'Sign-ins'
    WHEN p_table = 'health_reports'                               THEN 'Health Reports'
    WHEN p_table = 'residents'                                    THEN 'Residents'
    WHEN p_table IN ('inventory_items','inventory_transactions')  THEN 'Medicine & Supplies'
    WHEN p_table = 'health_services'                              THEN 'Health Services'
    WHEN p_table = 'announcements'                                THEN 'Announcements'
    WHEN p_table = 'concern_reports'                              THEN 'Concerns'
    WHEN p_table = 'users'                                        THEN 'Staff Accounts'
    WHEN p_table = 'puroks'                                       THEN 'Puroks'
    ELSE 'Other' END
$$;

CREATE OR REPLACE FUNCTION fn_audit_pk(p_table text)
RETURNS text LANGUAGE sql IMMUTABLE
AS $$
  SELECT CASE p_table
    WHEN 'puroks' THEN 'purok_id'                 WHEN 'users' THEN 'user_id'
    WHEN 'residents' THEN 'resident_id'           WHEN 'health_services' THEN 'service_id'
    WHEN 'health_reports' THEN 'report_id'        WHEN 'inventory_items' THEN 'item_id'
    WHEN 'inventory_transactions' THEN 'txn_id'   WHEN 'announcements' THEN 'announcement_id'
    WHEN 'concern_reports' THEN 'concern_id'      ELSE NULL END
$$;

CREATE OR REPLACE FUNCTION fn_audit_label(p_col text)
RETURNS text LANGUAGE sql IMMUTABLE
AS $$
  SELECT CASE p_col
    WHEN 'first_name' THEN 'First name'      WHEN 'middle_name' THEN 'Middle initial'
    WHEN 'last_name' THEN 'Last name'        WHEN 'sex' THEN 'Sex'
    WHEN 'birth_date' THEN 'Birth date'      WHEN 'civil_status' THEN 'Civil status'
    WHEN 'contact_no' THEN 'Contact number'  WHEN 'address_line' THEN 'Address'
    WHEN 'is_pwd' THEN 'PWD'                 WHEN 'is_active' THEN 'Active'
    WHEN 'registered_via' THEN 'Registered via'
    WHEN 'purok_id' THEN 'Purok'             WHEN 'purok_name' THEN 'Purok name'
    WHEN 'household_count' THEN 'Households' WHEN 'description' THEN 'Description'
    WHEN 'service_id' THEN 'Service'         WHEN 'service_code' THEN 'Service code'
    WHEN 'service_name' THEN 'Service name'  WHEN 'category' THEN 'Category'
    WHEN 'resident_id' THEN 'Resident'       WHEN 'report_id' THEN 'Health report'
    WHEN 'recorded_by' THEN 'Recorded by'    WHEN 'visit_date' THEN 'Visit date'
    WHEN 'visit_type' THEN 'Visit type'      WHEN 'chief_complaint' THEN 'Chief complaint'
    WHEN 'diagnosis' THEN 'Diagnosis'        WHEN 'temperature_c' THEN 'Temperature (' || chr(176) || 'C)'
    WHEN 'bp_systolic' THEN 'BP systolic'    WHEN 'bp_diastolic' THEN 'BP diastolic'
    WHEN 'status' THEN 'Status'              WHEN 'remarks' THEN 'Remarks'
    WHEN 'completed_at' THEN 'Completed at'
    WHEN 'sku' THEN 'SKU'                    WHEN 'item_id' THEN 'Item'
    WHEN 'item_name' THEN 'Item name'        WHEN 'unit' THEN 'Unit'
    WHEN 'current_stock' THEN 'Stock on hand' WHEN 'reorder_level' THEN 'Reorder level'
    WHEN 'expiry_date' THEN 'Expiry date'    WHEN 'txn_type' THEN 'Movement type'
    WHEN 'quantity' THEN 'Quantity'          WHEN 'txn_date' THEN 'Movement date'
    WHEN 'performed_by' THEN 'Performed by'
    WHEN 'title' THEN 'Title'                WHEN 'body' THEN 'Message'
    WHEN 'is_published' THEN 'Published'     WHEN 'publish_at' THEN 'Publish time'
    WHEN 'expires_at' THEN 'Expiry time'     WHEN 'created_by' THEN 'Created by'
    WHEN 'username' THEN 'Username'          WHEN 'full_name' THEN 'Full name'
    WHEN 'email' THEN 'Email'                WHEN 'role' THEN 'Role'
    WHEN 'password_changed' THEN 'Password'
    WHEN 'reporter_name' THEN 'Reporter'     WHEN 'reporter_first_name' THEN 'Reporter first name'
    WHEN 'reporter_last_name' THEN 'Reporter last name'
    WHEN 'reporter_middle_initial' THEN 'Reporter middle initial'
    WHEN 'reporter_birth_date' THEN 'Reporter birth date'
    WHEN 'public_note' THEN 'Note to resident' WHEN 'handled_by' THEN 'Handled by'
    ELSE initcap(replace(p_col, '_', ' ')) END
$$;

-- One value as readable text: Yes/No, Manila-time dates, names instead of ids.
CREATE OR REPLACE FUNCTION fn_audit_value(p_col text, p_val jsonb)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v text;
  r text;
BEGIN
  IF p_val IS NULL OR jsonb_typeof(p_val) = 'null' THEN RETURN 'empty'; END IF;
  IF jsonb_typeof(p_val) = 'boolean' THEN
    RETURN CASE WHEN p_val = 'true'::jsonb THEN 'Yes' ELSE 'No' END;
  END IF;
  v := p_val #>> '{}';
  IF btrim(v) = '' THEN RETURN 'empty'; END IF;

  IF v ~ '^[0-9]+$' THEN
    IF    p_col = 'purok_id'   THEN SELECT p.purok_name::text   INTO r FROM puroks p          WHERE p.purok_id   = v::integer;
    ELSIF p_col = 'service_id' THEN SELECT s.service_name::text INTO r FROM health_services s WHERE s.service_id = v::integer;
    ELSIF p_col = 'item_id'    THEN SELECT i.item_name::text    INTO r FROM inventory_items i WHERE i.item_id    = v::integer;
    ELSIF p_col = 'resident_id' THEN
      SELECT btrim(concat_ws(' ', x.first_name, x.last_name)) INTO r FROM residents x WHERE x.resident_id = v::bigint;
    ELSIF p_col IN ('recorded_by','performed_by','handled_by','created_by') THEN
      SELECT u.full_name::text INTO r FROM users u WHERE u.user_id = v::integer;
    ELSIF p_col = 'report_id' THEN r := 'Report #' || v;
    END IF;
    IF r IS NOT NULL THEN RETURN r; END IF;
  END IF;

  IF v ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}' THEN
    RETURN to_char(v::timestamptz AT TIME ZONE 'Asia/Manila', 'Mon DD, YYYY HH12:MI AM');
  ELSIF v ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN
    RETURN to_char(v::date, 'Mon DD, YYYY');
  END IF;

  RETURN CASE WHEN char_length(v) > 120 THEN left(v, 120) || chr(8230) ELSE v END;
END $$;

-- Names the record: "Juan Cruz", "Report #12 (Juan Cruz)", "Paracetamol 500mg", "CR-000004" ...
CREATE OR REPLACE FUNCTION fn_audit_record_label(p_table text, p_data jsonb)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_name text;
BEGIN
  IF p_data IS NULL THEN RETURN '?'; END IF;
  CASE p_table
    WHEN 'residents' THEN
      RETURN COALESCE(nullif(btrim(concat_ws(' ', p_data->>'first_name', p_data->>'last_name')), ''), 'Resident #' || (p_data->>'resident_id'));
    WHEN 'health_reports' THEN
      SELECT btrim(concat_ws(' ', r.first_name, r.last_name)) INTO v_name
      FROM residents r WHERE r.resident_id = nullif(p_data->>'resident_id', '')::bigint;
      RETURN 'Report #' || (p_data->>'report_id') || COALESCE(' (' || v_name || ')', '');
    WHEN 'health_services' THEN
      RETURN COALESCE(p_data->>'service_name', 'Service #' || (p_data->>'service_id'));
    WHEN 'inventory_items' THEN
      RETURN COALESCE(p_data->>'item_name', 'Item #' || (p_data->>'item_id'));
    WHEN 'inventory_transactions' THEN
      SELECT i.item_name::text INTO v_name FROM inventory_items i WHERE i.item_id = nullif(p_data->>'item_id', '')::integer;
      RETURN COALESCE(v_name, 'Item #' || (p_data->>'item_id'));
    WHEN 'announcements' THEN
      RETURN '"' || COALESCE(p_data->>'title', '#' || (p_data->>'announcement_id')) || '"';
    WHEN 'concern_reports' THEN
      RETURN 'CR-' || lpad(p_data->>'concern_id', 6, '0');
    WHEN 'users' THEN
      RETURN COALESCE(p_data->>'full_name', p_data->>'username', 'User #' || (p_data->>'user_id'));
    WHEN 'puroks' THEN
      RETURN COALESCE(p_data->>'purok_name', 'Purok #' || (p_data->>'purok_id'));
    ELSE
      RETURN COALESCE(p_data->>fn_audit_pk(p_table), '?');
  END CASE;
END $$;

-- Field-by-field detail as a JSON array: [{field,label,old,new}, ...]
--   INSERT -> filled fields (new)   DELETE -> filled fields (old)   UPDATE -> only fields that changed
CREATE OR REPLACE FUNCTION fn_audit_changes(p_table text, p_action text, p_old jsonb, p_new jsonb)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_out  jsonb  := '[]'::jsonb;
  v_pk   text   := fn_audit_pk(p_table);
  v_skip text[] := ARRAY['updated_at','created_at','password_hash'];
  k      text;
  v_o    jsonb;
  v_n    jsonb;
BEGIN
  IF p_table = 'users' THEN
    v_skip := v_skip || ARRAY['failed_attempts','locked_until','last_login_at','last_login_ip'];
  END IF;

  FOR k IN
    SELECT a.attname::text
    FROM   pg_attribute a
    WHERE  a.attrelid = to_regclass('agapbayan.' || quote_ident(p_table))
      AND  a.attnum > 0 AND NOT a.attisdropped
    ORDER  BY a.attnum
  LOOP
    CONTINUE WHEN k = ANY (v_skip) OR k = v_pk;
    v_o := p_old -> k;
    v_n := p_new -> k;

    IF p_action = 'INSERT' THEN
      CONTINUE WHEN v_n IS NULL OR jsonb_typeof(v_n) = 'null' OR btrim(v_n #>> '{}') = '';
      v_out := v_out || jsonb_build_array(jsonb_build_object(
                 'field', k, 'label', fn_audit_label(k), 'new', fn_audit_value(k, v_n)));
    ELSIF p_action = 'DELETE' THEN
      CONTINUE WHEN v_o IS NULL OR jsonb_typeof(v_o) = 'null' OR btrim(v_o #>> '{}') = '';
      v_out := v_out || jsonb_build_array(jsonb_build_object(
                 'field', k, 'label', fn_audit_label(k), 'old', fn_audit_value(k, v_o)));
    ELSE
      CONTINUE WHEN v_o IS NOT DISTINCT FROM v_n;
      v_out := v_out || jsonb_build_array(jsonb_build_object(
                 'field', k, 'label', fn_audit_label(k),
                 'old', fn_audit_value(k, v_o), 'new', fn_audit_value(k, v_n)));
    END IF;
  END LOOP;

  -- the password hash is never logged; only the fact that it changed
  IF p_action = 'UPDATE' AND (p_new ->> 'password_changed') = 'true' THEN
    v_out := v_out || jsonb_build_array(jsonb_build_object(
               'field', 'password_changed', 'label', 'Password', 'old', 'hidden', 'new', 'Changed'));
  END IF;
  RETURN v_out;
END $$;

-- The one-sentence description saved in audit_log.summary
CREATE OR REPLACE FUNCTION fn_audit_describe(p_table text, p_action text, p_old jsonb, p_new jsonb)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_data   jsonb  := COALESCE(p_new, p_old);
  v_label  text   := fn_audit_record_label(p_table, v_data);
  v_arrow  text   := ' ' || chr(8594) || ' ';
  v_times  text   := ' ' || chr(215) || ' ';
  v_noun   text;
  v_quiet  text[] := ARRAY['body','description','remarks','address_line','contact_no','birth_date','public_note'];
  v_ch     jsonb;
  v_fields text[];
  v_parts  text[] := '{}';
  v_total  integer;
  r        record;
BEGIN
  v_noun := CASE p_table
    WHEN 'health_reports' THEN 'health report'   WHEN 'residents' THEN 'resident'
    WHEN 'health_services' THEN 'health service' WHEN 'inventory_items' THEN 'inventory item'
    WHEN 'inventory_transactions' THEN 'stock movement' WHEN 'announcements' THEN 'announcement'
    WHEN 'concern_reports' THEN 'concern'        WHEN 'users' THEN 'staff account'
    WHEN 'puroks' THEN 'purok'                   ELSE p_table END;

  IF p_action = 'INSERT' THEN
    IF p_table = 'inventory_transactions' THEN
      RETURN 'Recorded stock ' || (p_new->>'txn_type') || ': ' || (p_new->>'quantity') || v_times || v_label;
    ELSIF p_table = 'concern_reports' THEN
      RETURN 'Concern ' || v_label || ' received from the public portal (' || COALESCE(p_new->>'category', 'other') || ')';
    ELSIF p_table = 'residents' AND (p_new->>'registered_via') = 'portal' THEN
      RETURN 'Resident registered automatically from a public concern: ' || v_label;
    END IF;
    RETURN 'Added ' || v_noun || ': ' || v_label;
  END IF;

  IF p_action = 'DELETE' THEN
    IF p_table = 'inventory_transactions' THEN
      RETURN 'Deleted stock movement: ' || (p_old->>'txn_type') || ' ' || (p_old->>'quantity') || v_times || v_label;
    END IF;
    RETURN 'Deleted ' || v_noun || ': ' || v_label;
  END IF;

  -- UPDATE ------------------------------------------------------------
  v_ch := fn_audit_changes(p_table, 'UPDATE', p_old, p_new);
  SELECT array_agg(e ->> 'field') INTO v_fields FROM jsonb_array_elements(v_ch) e;
  v_fields := COALESCE(v_fields, '{}');

  IF 'password_changed' = ANY (v_fields) AND cardinality(v_fields) = 1 THEN
    RETURN 'Changed the password of ' || v_label;
  END IF;
  IF p_table = 'users' AND 'is_active' = ANY (v_fields) THEN
    RETURN CASE WHEN (p_new->>'is_active') = 'true' THEN 'Reactivated' ELSE 'Deactivated' END || ' staff account: ' || v_label;
  END IF;
  IF p_table = 'residents' AND v_fields = ARRAY['is_active'] THEN
    RETURN CASE WHEN (p_new->>'is_active') = 'true' THEN 'Reactivated' ELSE 'Deactivated' END || ' resident: ' || v_label;
  END IF;
  IF p_table = 'inventory_items' AND v_fields = ARRAY['current_stock'] THEN
    RETURN 'Stock of ' || v_label || ' adjusted automatically by a stock movement: '
           || (p_old->>'current_stock') || v_arrow || (p_new->>'current_stock');
  END IF;

  FOR r IN SELECT e ->> 'field' AS f, e ->> 'label' AS l, e ->> 'old' AS o, e ->> 'new' AS n
           FROM jsonb_array_elements(v_ch) e
  LOOP
    CONTINUE WHEN r.f = 'completed_at' AND 'status' = ANY (v_fields);      -- automatic companion of a status change
    IF r.f = 'password_changed' THEN
      v_parts := v_parts || 'Password changed';
    ELSIF r.f = ANY (v_quiet) THEN
      v_parts := v_parts || (r.l || ' edited');
    ELSE
      v_parts := v_parts || (r.l || ': ' || COALESCE(r.o, 'empty') || v_arrow || COALESCE(r.n, 'empty'));
    END IF;
  END LOOP;

  v_total := cardinality(v_parts);
  IF v_total = 0 THEN
    RETURN 'Updated ' || v_noun || ': ' || v_label;
  END IF;
  RETURN 'Updated ' || v_noun || ' ' || v_label || ': '
         || array_to_string(v_parts[1:4], '; ')
         || CASE WHEN v_total > 4 THEN ' (+' || (v_total - 4) || ' more)' ELSE '' END;
END $$;

-- ---------------------------------------------------------------------
-- 8.3  The audit trigger: now saves who, where and a readable sentence
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION trg_audit_log() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_pk     text    := TG_ARGV[0];
  v_noise  text[]  := ARRAY['updated_at'];
  v_old    jsonb;
  v_new    jsonb;
  v_actor  integer := nullif(current_setting('agapbayan.actor', true), '')::integer;
  v_name   text;
  v_role   text;
  v_fields text[];
  v_row    jsonb;
BEGIN
  IF TG_TABLE_NAME = 'users' THEN
    v_noise := v_noise || ARRAY['failed_attempts','locked_until','last_login_at','last_login_ip'];
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - 'password_hash';
    v_row := to_jsonb(NEW);
  ELSIF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD);
    v_new := to_jsonb(NEW);
    IF (v_old ->> 'password_hash') IS DISTINCT FROM (v_new ->> 'password_hash') THEN
      v_new := v_new || '{"password_changed": true}'::jsonb;        -- never log the hash itself
    END IF;
    v_old := v_old - 'password_hash';
    v_new := v_new - 'password_hash';
    IF (v_old - v_noise) = (v_new - v_noise) THEN
      RETURN NULL;                                                  -- nothing worth logging
    END IF;
    v_row := to_jsonb(NEW);
    SELECT array_agg(k ORDER BY k) INTO v_fields
    FROM   jsonb_object_keys(v_new) k
    WHERE  NOT (k = ANY (v_noise)) AND (v_new -> k) IS DISTINCT FROM (v_old -> k);
  ELSE
    v_old := to_jsonb(OLD) - 'password_hash';
    v_row := to_jsonb(OLD);
  END IF;

  -- who: the staff member stamped by fn_require_role, otherwise the public portal / the system
  IF v_actor IS NOT NULL THEN
    SELECT u.full_name::text, u.role::text INTO v_name, v_role FROM users u WHERE u.user_id = v_actor;
  END IF;
  IF v_name IS NULL THEN
    v_name := CASE
      WHEN v_actor IS NULL AND TG_TABLE_NAME IN ('concern_reports','residents','health_reports') THEN 'Resident (public portal)'
      WHEN v_actor IS NULL THEN 'System'
      ELSE 'User #' || v_actor END;
  END IF;

  INSERT INTO audit_log (table_name, record_id, action, old_data, new_data, changed_by,
                         category, summary, changed_fields, actor_name, actor_role)
  VALUES (TG_TABLE_NAME, v_row ->> v_pk, TG_OP, v_old, v_new, v_actor,
          fn_audit_category(TG_TABLE_NAME, TG_OP),
          fn_audit_describe(TG_TABLE_NAME, TG_OP, v_old, v_new),
          v_fields, v_name, v_role);
  RETURN NULL;                                                      -- AFTER trigger: return value ignored
END $$;

-- concern_reports: PostgreSQL fires triggers alphabetically. Rename its audit trigger so
-- "Concern received" is logged BEFORE the follow-up entries trg_concern_reports_ai causes
-- (resident auto-registered, health report created), keeping the log in the order things happened.
DROP TRIGGER IF EXISTS trg_concern_reports_audit   ON concern_reports;
DROP TRIGGER IF EXISTS trg_concern_reports_a_audit ON concern_reports;
CREATE TRIGGER trg_concern_reports_a_audit
  AFTER INSERT OR UPDATE OR DELETE ON concern_reports
  FOR EACH ROW EXECUTE FUNCTION trg_audit_log('concern_id');

-- ---------------------------------------------------------------------
-- 8.4  Sign-ins, failed sign-ins, lock-outs and sign-outs
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE sp_record_login(p_user_id integer, p_success boolean, p_ip inet DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_name text;
  v_role text;
  v_fail integer;
BEGIN
  IF p_user_id IS NULL OR p_success IS NULL THEN
    RAISE EXCEPTION 'user id and success flag are required';
  END IF;

  IF p_success THEN
    UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = now(), last_login_ip = p_ip
    WHERE  user_id = p_user_id
    RETURNING full_name, role INTO v_name, v_role;
  ELSE
    UPDATE users
    SET    failed_attempts = failed_attempts + 1,
           locked_until    = CASE WHEN failed_attempts + 1 >= 5 THEN now() + interval '15 minutes' ELSE locked_until END
    WHERE  user_id = p_user_id
    RETURNING full_name, role, failed_attempts INTO v_name, v_role, v_fail;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'User % not found', p_user_id USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO audit_log (table_name, record_id, action, changed_by, category, summary,
                         actor_name, actor_role, client_ip, new_data)
  VALUES ('users', p_user_id::text,
          CASE WHEN p_success THEN 'LOGIN' ELSE 'FAILED' END,
          p_user_id, 'Sign-ins',
          CASE
            WHEN p_success    THEN v_name || ' signed in'
            WHEN v_fail >= 5  THEN 'Failed sign-in for ' || v_name || '. The account is locked for 15 minutes after ' || v_fail || ' failed attempts in a row'
            ELSE 'Failed sign-in attempt for ' || v_name || ' (attempt ' || v_fail || ' of 5)'
          END,
          v_name, v_role, p_ip,
          CASE WHEN p_ip IS NULL THEN NULL ELSE jsonb_build_object('ip', host(p_ip)) END);
END $$;

-- Called by login.php / api.php when staff sign out (p_reason: 'manual' or 'idle').
-- It never raises for an unknown user: signing out must always work.
CREATE OR REPLACE PROCEDURE sp_record_logout(p_user_id integer, p_reason text DEFAULT 'manual')
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_name text;
  v_role text;
BEGIN
  SELECT u.full_name::text, u.role::text INTO v_name, v_role
  FROM   users u WHERE u.user_id = p_user_id AND u.role IN ('admin','health_worker');
  IF NOT FOUND THEN
    RETURN;
  END IF;
  INSERT INTO audit_log (table_name, record_id, action, changed_by, category, summary, actor_name, actor_role)
  VALUES ('users', p_user_id::text, 'LOGOUT', p_user_id, 'Sign-ins',
          CASE WHEN p_reason = 'idle' THEN v_name || ' was signed out after being inactive'
               ELSE v_name || ' signed out' END,
          v_name, v_role);
END $$;

REVOKE ALL ON PROCEDURE sp_record_logout(integer, text) FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE sp_record_login(integer, boolean, inet) TO agap_auth;
GRANT EXECUTE ON PROCEDURE sp_record_logout(integer, text)         TO agap_auth;

-- ---------------------------------------------------------------------
-- 8.5  Admin read functions (filters + paging)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_audit_log(
  p_category text    DEFAULT NULL,    -- 'Health Reports', 'Residents', 'Medicine & Supplies', ...
  p_action   text    DEFAULT NULL,    -- INSERT | UPDATE | DELETE | LOGIN | LOGOUT | FAILED
  p_actor    integer DEFAULT NULL,    -- user_id of the person who acted
  p_from     date    DEFAULT NULL,    -- Manila calendar dates, inclusive
  p_to       date    DEFAULT NULL,
  p_search   text    DEFAULT NULL,    -- keyword in the sentence, the person's name or the record id
  p_record   text    DEFAULT NULL,
  p_table    text    DEFAULT NULL,
  p_limit    integer DEFAULT 50,
  p_offset   integer DEFAULT 0)
RETURNS TABLE (audit_id bigint, changed_at timestamptz, category text, table_name text, record_id text,
               action text, summary text, changed_by integer, actor_name text, actor_role text,
               changes jsonb, old_data jsonb, new_data jsonb, client_ip text, total_count bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT s.audit_id, s.changed_at,
         COALESCE(s.category, fn_audit_category(s.table_name, s.action)),
         s.table_name, s.record_id, s.action::text,
         COALESCE(s.summary, fn_audit_describe(s.table_name, s.action, s.old_data, s.new_data)),
         s.changed_by,
         COALESCE(s.actor_name, (SELECT u.full_name::text FROM users u WHERE u.user_id = s.changed_by),
                  CASE WHEN s.changed_by IS NULL THEN 'System' ELSE 'User #' || s.changed_by END),
         COALESCE(s.actor_role, (SELECT u.role::text FROM users u WHERE u.user_id = s.changed_by)),
         CASE WHEN s.action IN ('LOGIN','LOGOUT','FAILED')
              THEN CASE WHEN s.client_ip IS NULL THEN '[]'::jsonb
                        ELSE jsonb_build_array(jsonb_build_object('label', 'IP address', 'new', host(s.client_ip))) END
              ELSE fn_audit_changes(s.table_name, s.action, s.old_data, s.new_data) END,
         s.old_data, s.new_data, host(s.client_ip), s.total_count
  FROM (
    SELECT a.*, count(*) OVER () AS total_count
    FROM   audit_log a
    WHERE  (p_category IS NULL OR a.category = p_category)
      AND  (p_action   IS NULL OR a.action   = p_action)
      AND  (p_actor    IS NULL OR a.changed_by = p_actor)
      AND  (p_table    IS NULL OR a.table_name = p_table)
      AND  (p_record   IS NULL OR a.record_id  = p_record)
      AND  (p_from     IS NULL OR a.changed_at >= (p_from::timestamp AT TIME ZONE 'Asia/Manila'))
      AND  (p_to       IS NULL OR a.changed_at <  ((p_to + 1)::timestamp AT TIME ZONE 'Asia/Manila'))
      AND  (nullif(btrim(p_search), '') IS NULL
            OR a.summary    ILIKE '%' || fn_escape_like(btrim(p_search)) || '%'
            OR a.actor_name ILIKE '%' || fn_escape_like(btrim(p_search)) || '%'
            OR a.record_id  =  btrim(p_search))
    ORDER  BY a.changed_at DESC, a.audit_id DESC
    LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
    OFFSET GREATEST(COALESCE(p_offset, 0), 0)
  ) s
  ORDER BY s.changed_at DESC, s.audit_id DESC
$$;

CREATE OR REPLACE FUNCTION fn_audit_stats()
RETURNS TABLE (events_today bigint, changes_7d bigint, active_staff_7d bigint, failed_signins_7d bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT count(*) FILTER (WHERE changed_at >= (date_trunc('day', now() AT TIME ZONE 'Asia/Manila') AT TIME ZONE 'Asia/Manila')),
         count(*) FILTER (WHERE action IN ('INSERT','UPDATE','DELETE')),
         count(DISTINCT changed_by) FILTER (WHERE changed_by IS NOT NULL),
         count(*) FILTER (WHERE action = 'FAILED')
  FROM   audit_log
  WHERE  changed_at >= now() - interval '7 days'
$$;

REVOKE ALL ON FUNCTION fn_audit_category(text, text), fn_audit_pk(text), fn_audit_label(text),
                       fn_audit_value(text, jsonb), fn_audit_record_label(text, jsonb),
                       fn_audit_changes(text, text, jsonb, jsonb), fn_audit_describe(text, text, jsonb, jsonb),
                       fn_audit_log(text, text, integer, date, date, text, text, text, integer, integer),
                       fn_audit_stats()
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_audit_log(text, text, integer, date, date, text, text, text, integer, integer),
                          fn_audit_stats()
  TO agap_admin;

-- ---------------------------------------------------------------------
-- 8.6  One-time fill of the new columns for entries written before this upgrade.
--      Only the derived presentation columns are set; old_data / new_data are
--      untouched. The append-only guard is lifted for this single statement and
--      restored in the same transaction.
-- ---------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM audit_log WHERE summary IS NULL) THEN
    ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_immutable;
    UPDATE audit_log a
    SET    category   = fn_audit_category(a.table_name, a.action),
           summary    = fn_audit_describe(a.table_name, a.action, a.old_data, a.new_data),
           actor_name = COALESCE((SELECT u.full_name::text FROM users u WHERE u.user_id = a.changed_by),
                                 CASE WHEN a.changed_by IS NULL THEN 'System' ELSE 'User #' || a.changed_by END),
           actor_role = (SELECT u.role::text FROM users u WHERE u.user_id = a.changed_by)
    WHERE  a.summary IS NULL;
    ALTER TABLE audit_log ENABLE TRIGGER trg_audit_log_immutable;
  END IF;
END $$;

ANALYZE audit_log;

RESET ROLE;
