-- =====================================================================
-- AGAPBAYAN  |  07_triggers.sql  |  Automation: audit, stock, status, timestamps
-- RUN AS : psql -U postgres -d agapbayan -f 07_triggers.sql
-- Run AFTER 03_seed_1m.sql (so the 1M seed rows are not audited one by one).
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
-- =====================================================================
\set ON_ERROR_STOP on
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
                           'inventory_items','inventory_transactions','announcements']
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
        ('announcements','announcement_id')) AS v(tbl, pk)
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
-- 6. Lock down trigger/helper functions (they are never called directly)
-- =====================================================================
REVOKE ALL ON FUNCTION trg_set_updated_at, trg_audit_log, trg_audit_log_immutable, trg_health_reports_biu,
                       trg_inventory_txn_validate, trg_inventory_txn_stock, trg_inventory_low_stock,
                       trg_announcements_biu, fn_txn_delta, fn_apply_stock_delta
  FROM PUBLIC;

-- =====================================================================
-- 7. DEMONSTRATION: watch records change when triggers fire.
--    Everything runs inside a transaction that is ROLLED BACK, so no demo
--    data remains. Output appears as NOTICE lines + the result sets.
-- =====================================================================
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

RESET ROLE;

-- Final check: list all triggers
SELECT event_object_table AS table_name, trigger_name, action_timing, string_agg(event_manipulation, ' OR ' ORDER BY event_manipulation) AS events
FROM   information_schema.triggers
WHERE  trigger_schema = 'agapbayan'
GROUP  BY event_object_table, trigger_name, action_timing
ORDER  BY 1, 2;
