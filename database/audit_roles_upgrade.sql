-- =====================================================================
-- AGAPBAYAN | audit_roles_upgrade.sql
-- Run AFTER audit_upgrade.sql. Safe to run more than once:
--     psql -U postgres -d agapbayan -f audit_roles_upgrade.sql
--
-- Staff (admin, health_worker) are rows in the users table, so the audit log
-- always knew who they were. Residents and public visitors have no users row,
-- so their actions showed up as a blank role / "System". This upgrade:
--   * saves a role on EVERY audit entry:
--       admin | health_worker | resident | public | system
--         resident = a resident signed in to the resident portal
--         public   = a visitor without an account (public concern form)
--         system   = automatic work and maintenance done straight in SQL
--   * records resident-portal sign-ins and sign-outs
--     (sp_record_resident_login / sp_record_resident_logout)
--   * adds a Role filter to fn_audit_log() (new last argument p_role)
-- No old rows are rewritten: older entries get their role worked out when read.
-- =====================================================================
\set ON_ERROR_STOP on

SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- 1. Effective role of an entry (stored value, else derived for old rows)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_audit_effective_role(p_role text, p_by integer, p_name text)
RETURNS text LANGUAGE sql IMMUTABLE
AS $$
  SELECT COALESCE(p_role,
           CASE WHEN p_by IS NOT NULL THEN NULL                       -- staff: looked up in users by the reader
                WHEN p_name = 'Resident (public portal)' THEN 'public'
                ELSE 'system' END)
$$;
REVOKE ALL ON FUNCTION fn_audit_effective_role(text, integer, text) FROM PUBLIC;

-- ---------------------------------------------------------------------
-- 2. Audit trigger: staff keep their users role; everyone else gets
--    'public' (agap_guest connection) or 'system' (anything else).
--    "Who connected" is the login role: session_user, or the role set with
--    SET ROLE when testing from psql.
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
  v_login  text    := CASE WHEN COALESCE(current_setting('role', true), 'none') IN ('none', '')
                           THEN session_user::text ELSE current_setting('role', true) END;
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

  -- who: the staff member stamped by fn_require_role ...
  IF v_actor IS NOT NULL THEN
    SELECT u.full_name::text, u.role::text INTO v_name, v_role FROM users u WHERE u.user_id = v_actor;
  END IF;
  -- ... otherwise a visitor on the public portal, or the system itself
  IF v_name IS NULL THEN
    IF v_actor IS NOT NULL THEN
      v_name := 'User #' || v_actor;
    ELSIF v_login = 'agap_guest' THEN
      v_name := 'Resident (public portal)';
      v_role := 'public';
    ELSE
      v_name := 'System';
      v_role := 'system';
    END IF;
  END IF;

  INSERT INTO audit_log (table_name, record_id, action, old_data, new_data, changed_by,
                         category, summary, changed_fields, actor_name, actor_role)
  VALUES (TG_TABLE_NAME, v_row ->> v_pk, TG_OP, v_old, v_new, v_actor,
          fn_audit_category(TG_TABLE_NAME, TG_OP),
          fn_audit_describe(TG_TABLE_NAME, TG_OP, v_old, v_new),
          v_fields, v_name, v_role);
  RETURN NULL;                                                      -- AFTER trigger: return value ignored
END $$;

-- ---------------------------------------------------------------------
-- 3. Resident portal sign-in / sign-out (residents have no users row)
--    Called by the PHP portal on the agap_resident_auth connection.
--    Never raises for an unknown resident: the portal must keep working.
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE sp_record_resident_login(p_resident_id bigint, p_ip inet DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_name text;
BEGIN
  SELECT btrim(concat_ws(' ', r.first_name, r.last_name)) INTO v_name
  FROM   residents r WHERE r.resident_id = p_resident_id AND r.is_active;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  INSERT INTO audit_log (table_name, record_id, action, changed_by, category, summary,
                         actor_name, actor_role, client_ip, new_data)
  VALUES ('residents', p_resident_id::text, 'LOGIN', NULL, 'Sign-ins',
          v_name || ' (resident) signed in to the resident portal',
          v_name, 'resident', p_ip,
          CASE WHEN p_ip IS NULL THEN NULL ELSE jsonb_build_object('ip', host(p_ip)) END);
END $$;

CREATE OR REPLACE PROCEDURE sp_record_resident_logout(p_resident_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_name text;
BEGIN
  SELECT btrim(concat_ws(' ', r.first_name, r.last_name)) INTO v_name
  FROM   residents r WHERE r.resident_id = p_resident_id;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  INSERT INTO audit_log (table_name, record_id, action, changed_by, category, summary, actor_name, actor_role)
  VALUES ('residents', p_resident_id::text, 'LOGOUT', NULL, 'Sign-ins',
          v_name || ' (resident) signed out of the resident portal', v_name, 'resident');
END $$;

REVOKE ALL ON PROCEDURE sp_record_resident_login(bigint, inet), sp_record_resident_logout(bigint) FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE sp_record_resident_login(bigint, inet), sp_record_resident_logout(bigint) TO agap_resident_auth;

-- ---------------------------------------------------------------------
-- 4. fn_audit_log with a Role filter (p_role is the new LAST argument)
-- ---------------------------------------------------------------------
DROP FUNCTION IF EXISTS fn_audit_log(text, text, integer, date, date, text, text, text, integer, integer);

CREATE OR REPLACE FUNCTION fn_audit_log(
  p_category text    DEFAULT NULL,
  p_action   text    DEFAULT NULL,
  p_actor    integer DEFAULT NULL,
  p_from     date    DEFAULT NULL,
  p_to       date    DEFAULT NULL,
  p_search   text    DEFAULT NULL,
  p_record   text    DEFAULT NULL,
  p_table    text    DEFAULT NULL,
  p_limit    integer DEFAULT 50,
  p_offset   integer DEFAULT 0,
  p_role     text    DEFAULT NULL)    -- admin | health_worker | resident | public | system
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
         COALESCE(fn_audit_effective_role(s.actor_role, s.changed_by, s.actor_name),
                  (SELECT u.role::text FROM users u WHERE u.user_id = s.changed_by)),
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
      AND  (p_role     IS NULL OR fn_audit_effective_role(a.actor_role, a.changed_by, a.actor_name) = p_role)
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

REVOKE ALL ON FUNCTION fn_audit_log(text, text, integer, date, date, text, text, text, integer, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_audit_log(text, text, integer, date, date, text, text, text, integer, integer, text) TO agap_admin;

ANALYZE audit_log;
RESET ROLE;
