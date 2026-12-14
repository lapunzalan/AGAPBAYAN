-- =====================================================================
-- AGAPBAYAN  |  06_procedures.sql  |  Stored procedures (CALL) for write operations
-- RUN AS : psql -U postgres -d agapbayan -f 06_procedures.sql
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
-- =====================================================================
\set ON_ERROR_STOP on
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
    RAISE EXCEPTION 'Username "%" is already taken', p_username USING ERRCODE = '23505';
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

-- =====================================================================
-- GRANTS (least privilege)
-- =====================================================================
REVOKE ALL ON ALL PROCEDURES IN SCHEMA agapbayan FROM PUBLIC;
REVOKE ALL ON FUNCTION fn_require_role FROM PUBLIC;           -- internal helper only

GRANT EXECUTE ON PROCEDURE sp_record_login TO agap_auth;

GRANT EXECUTE ON PROCEDURE sp_create_resident, sp_create_health_report, sp_update_health_report,
                           sp_create_announcement, sp_update_announcement,
                           sp_create_inventory_item, sp_update_inventory_item, sp_create_inventory_txn
      TO agap_health_worker;

GRANT EXECUTE ON ALL PROCEDURES IN SCHEMA agapbayan TO agap_admin;
-- guests and resident_auth intentionally receive NO procedure privileges.

RESET ROLE;

-- ---------------------------------------------------------------------
-- Example calls (PHP/psql). Replace ids with real values.
-- ---------------------------------------------------------------------
-- CALL agapbayan.sp_create_health_report(2, 100::bigint, 1, current_date, 'Walk-in', 'Fever', NULL,
--                                         38.2, 120, 80, 'Pending', NULL, NULL::bigint);
-- CALL agapbayan.sp_update_health_report(2, 1000001::bigint, p_status => 'Completed', p_diagnosis => 'Viral fever');
-- CALL agapbayan.sp_create_inventory_txn(2, 1, 'OUT', 10, NULL, 3, 'Dispensed', NULL::bigint, NULL::integer);
-- CALL agapbayan.sp_delete_health_report(1, 1000001::bigint);
