-- =====================================================================
-- AGAPBAYAN  |  05_functions.sql  |  Read/report functions (RETURNS TABLE / scalar)
-- RUN AS : psql -U postgres -d agapbayan -f 05_functions.sql
-- Idempotent (CREATE OR REPLACE).
--
-- All public functions are SECURITY DEFINER (they run as agap_owner) with a
-- pinned search_path, so app roles need NO table privileges. EXECUTE is
-- granted explicitly per role at the bottom of this file.
--
-- PHP usage example:
--   $st = $pdo->prepare('SELECT * FROM fn_search_residents(:q, :purok, :lim, :off)');
-- =====================================================================
\set ON_ERROR_STOP on
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- ---------------------------------------------------------------------
-- Helper: escape LIKE wildcards in user input (prevents '%'/'_' abuse)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_escape_like(p_text text)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT replace(replace(replace(p_text, '\', '\\'), '%', '\%'), '_', '\_') $$;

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

RESET ROLE;

CREATE OR REPLACE FUNCTION public.get_login_account(p_email varchar)
RETURNS TABLE (
    id              integer,
    name            varchar,
    email           varchar,
    role            varchar,
    password_hash   text,
    profile_picture text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT u.user_id::integer,
         u.full_name::varchar,
         u.email::varchar,
         u.role::varchar,
         u.password_hash,
         NULL::text AS profile_picture
  FROM   agapbayan.users u
  WHERE  u.is_active
    AND  (u.locked_until IS NULL OR u.locked_until <= now())
    AND  (lower(u.email) = lower(btrim(p_email)) OR lower(u.username) = lower(btrim(p_email)))
  LIMIT  1
$$;

ALTER FUNCTION public.get_login_account(varchar) OWNER TO agap_owner;
GRANT USAGE ON SCHEMA public TO agap_auth;
GRANT EXECUTE ON FUNCTION public.get_login_account(varchar) TO agap_auth;

SET ROLE agap_owner;
SET search_path = agapbayan, public;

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
  ORDER  BY r.last_name, r.first_name, r.resident_id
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
    ' ORDER BY h.visit_date DESC, h.report_id DESC LIMIT $8 OFFSET $9'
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
-- health workers
GRANT EXECUTE ON FUNCTION fn_search_residents, fn_search_health_reports, fn_count_health_reports,
                          fn_get_health_report, fn_dashboard_summary, fn_purok_summary,
                          fn_monthly_report_stats, fn_service_utilization, fn_inventory_stock_check,
                          fn_is_stock_sufficient, fn_inventory_item_history, fn_list_services,
                          fn_public_announcements
      TO agap_health_worker;
-- admin: everything defined so far (+ audit trail and admin announcement list)
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agapbayan TO agap_admin;
-- (fn_escape_like and fn_hr_where are internal helpers: they run inside
--  SECURITY DEFINER functions as agap_owner, so callers need no grant.)

RESET ROLE;

-- Smoke tests (run as postgres/agap_owner)
-- SELECT * FROM agapbayan.fn_dashboard_summary();
-- SELECT * FROM agapbayan.fn_purok_summary();
-- SELECT * FROM agapbayan.fn_search_health_reports(p_status => 'Pending', p_limit => 5);
-- SELECT * FROM agapbayan.fn_inventory_stock_check(true);
